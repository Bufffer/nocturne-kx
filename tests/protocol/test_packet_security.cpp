// Packet-layer security tests for wire v4:
//   * decrypt requires a pinned sender unless anonymous senders are allowed
//     explicitly, and every signature and signer binding must agree,
//   * every header field is authenticated by the AEAD (even unsigned packets),
//   * replay counters advance only after authentication,
//   * replay tracking fails closed without an authenticated sender,
//   * counters are scoped per pinned sender,
//   * sender counters never repeat and strictly increase, with or without a DB,
//   * ReplayDB creation is exclusive and a counter-bound store needs its counter,
//   * a ReplayDB store has one holder at a time, and every write is crash-safe.
//
// These call the production entry points in src/protocol/messaging.cpp.

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "core/file_io.hpp"
#include "core/flags.hpp"
#include "core/types.hpp"
#include "hsm/inline/hsm_interface.hpp"
#include "protocol/keys.hpp"
#include "protocol/messaging.hpp"
#include "protocol/packet.hpp"
#include "protocol/packet_io.hpp"
#include "security/inline/replay_db.hpp"
#ifdef NOCTURNE_ENABLE_PQC
#include "pqc/kem/kem_factory.hpp"
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <latch>
#include <limits>
#include <numeric>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <sodium.h>

using namespace nocturne;

namespace {

void init_once() {
    static const bool ok = sodium_init() >= 0;
    REQUIRE(ok);
}

/// In-memory Ed25519 signer implementing the CLI's HSM interface.
class MemSigner final : public HSMInterface {
  public:
    MemSigner() { kp_ = gen_ed25519(); }
    ~MemSigner() override { sodium_memzero(kp_.sk.data(), kp_.sk.size()); }
    std::array<std::uint8_t, crypto_sign_BYTES> sign(BytesView data) override {
        std::array<std::uint8_t, crypto_sign_BYTES> sig{};
        crypto_sign_detached(sig.data(), nullptr, data.data(), data.size(), kp_.sk.data());
        return sig;
    }
    std::optional<std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>> get_public_key() override {
        return kp_.pk;
    }
    bool has_key(const std::string&) override { return true; }
    std::vector<std::uint8_t> generate_random(std::size_t n) override {
        std::vector<std::uint8_t> v(n);
        randombytes_buf(v.data(), v.size());
        return v;
    }
    bool is_healthy() override { return true; }
    const std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>& pk() const { return kp_.pk; }

  private:
    Ed25519KeyPair kp_{};
};

/// The lock file next to a store: "<db>.lock" (ReplayDB::lock_file_path).
std::filesystem::path lock_path(const std::filesystem::path& db) {
    return db.string() + ".lock";
}

/// Temporary ReplayDB backed by a unique file; removed on destruction.
struct TempReplayDB {
    std::filesystem::path path;
    std::filesystem::path key;
    std::optional<ReplayDB> db;
    TempReplayDB() {
        std::array<std::uint8_t, 8> r{};
        randombytes_buf(r.data(), r.size());
        std::string s;
        for (auto b : r) { s += "0123456789abcdef"[b >> 4]; s += "0123456789abcdef"[b & 15]; }
        const auto dir = std::filesystem::temp_directory_path();
        path = dir / ("nocturne-replay-" + s + ".db");
        key = dir / ("nocturne-replay-" + s + ".key");
        std::array<std::uint8_t, crypto_generichash_KEYBYTES> k{};
        randombytes_buf(k.data(), k.size());
        {
            std::ofstream f(key, std::ios::binary);
            f.write(reinterpret_cast<const char*>(k.data()), static_cast<std::streamsize>(k.size()));
        }
        db.emplace(path, key, std::nullopt, ReplayDbOpen::CreateNew);
    }
    ~TempReplayDB() {
        db.reset();
        std::error_code ec;
        std::filesystem::remove_all(path, ec);  // A test may have put a directory there.
        std::filesystem::remove(lock_path(path), ec);
        std::filesystem::remove(key, ec);
    }
    ReplayDB* get() { return &*db; }
};

/// Removes the listed files when the scope ends, also after a failed REQUIRE.
struct RemoveOnExit {
    std::vector<std::filesystem::path> paths;
    ~RemoveOnExit() {
        std::error_code ec;
        for (const auto& p : paths) std::filesystem::remove(p, ec);
    }
};

/// Temporary files that writes of @p target left next to it ("<target>.tmp...").
std::vector<std::filesystem::path> stray_temp_files(const std::filesystem::path& target) {
    const std::string                  prefix = target.filename().string() + ".tmp";
    std::vector<std::filesystem::path> found;
    for (const auto& entry : std::filesystem::directory_iterator(target.parent_path())) {
        if (entry.path().filename().string().starts_with(prefix)) found.push_back(entry.path());
    }
    return found;
}

/// Makes every write of the store at @p db fail: its path becomes a
/// non-empty directory, which no rename replaces. The store's content is
/// gone from disk until a write succeeds again.
void block_store_path(const std::filesystem::path& db) {
    std::filesystem::remove(db);
    std::filesystem::create_directories(db / "blocker");
}

/// Writes @p value to an external-counter file in its on-disk format.
void write_counter(const std::filesystem::path& ctr, std::uint64_t value) {
    Bytes b;
    write_u64_le(b, value);
    write_all(ctr, b);
}

std::uint64_t read_counter(const std::filesystem::path& ctr) {
    const Bytes b = read_all(ctr);
    REQUIRE(b.size() == 8);
    return read_u64_le(b.data());
}

/// Captures everything written to std::cerr while it exists.
class CerrCapture {
  public:
    CerrCapture() : old_{std::cerr.rdbuf(captured_.rdbuf())} {}
    ~CerrCapture() { std::cerr.rdbuf(old_); }
    CerrCapture(const CerrCapture&)            = delete;
    CerrCapture& operator=(const CerrCapture&) = delete;
    [[nodiscard]] std::string text() const { return captured_.str(); }

  private:
    std::ostringstream captured_;  // Declared first: constructed before old_ is taken.
    std::streambuf*    old_;
};

/// True when every element is greater than the one before it.
bool strictly_increasing(const std::vector<std::uint64_t>& v) {
    return std::ranges::adjacent_find(v, std::greater_equal<>{}) == v.end();
}

/// Microseconds since the Unix epoch, the unit of the sender's clock counter.
std::uint64_t unix_micros() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

/// Runs @p rounds rounds of @p senders threads that start together, each
/// encrypting @p per_sender packets with @p encrypt. Requires that nothing
/// fails, that every sender's own counters increase and that no counter is
/// sent twice; returns all counters, sorted. Many short rounds, because a
/// sender race fires mostly while the threads still run in step.
template <typename Encrypt>
std::vector<std::uint64_t> counters_from_concurrent_senders(int rounds, int senders, int per_sender,
                                                            const Encrypt& encrypt) {
    std::vector<std::uint64_t> all;
    for (int round = 0; round < rounds; ++round) {
        CAPTURE(round);
        std::vector<std::vector<std::uint64_t>> sent(static_cast<std::size_t>(senders));
        std::atomic<int> failures{0};  // Counted, not asserted: Catch2 assertions are not thread-safe.
        std::latch       start{senders};
        {
            std::vector<std::jthread> threads;
            threads.reserve(sent.size());
            for (auto& mine : sent) {
                threads.emplace_back([&] {
                    start.arrive_and_wait();
                    for (int i = 0; i < per_sender; ++i) {
                        try {
                            const auto wire = encrypt();
                            if (!wire) { ++failures; continue; }
                            const auto packet = deserialize(*wire);
                            if (!packet) { ++failures; continue; }
                            mine.push_back(packet->counter);
                        } catch (...) {
                            ++failures;
                        }
                    }
                });
            }
        }  // The jthreads join here.
        REQUIRE(failures.load() == 0);
        for (const auto& mine : sent) {
            REQUIRE(strictly_increasing(mine));
            all.insert(all.end(), mine.begin(), mine.end());
        }
    }
    std::ranges::sort(all);
    REQUIRE(std::ranges::adjacent_find(all) == all.end());
    return all;
}

/// 1, 2, ..., n.
std::vector<std::uint64_t> one_to(std::size_t n) {
    std::vector<std::uint64_t> v(n);
    std::iota(v.begin(), v.end(), std::uint64_t{1});
    return v;
}

/// Writes a ReplayDB file byte-for-byte as every version before counter
/// binding did: [u64 version|MSB][24B nonce][u32 ct_len][ct], with
/// ct = XChaCha20-Poly1305(content, AAD = version) under
/// BLAKE2b(key = "replaydb-enc", msg = MAC key).
void write_store_v1(const std::filesystem::path& path, const std::filesystem::path& mac_key_file,
                    std::uint64_t version, std::string_view content) {
    Bytes mac_key = read_all(mac_key_file);
    REQUIRE(mac_key.size() == crypto_generichash_KEYBYTES);
    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_KEYBYTES> enc{};
    static constexpr char kInfo[] = "replaydb-enc";
    REQUIRE(crypto_generichash(enc.data(), enc.size(), mac_key.data(), mac_key.size(),
                               reinterpret_cast<const unsigned char*>(kInfo), sizeof(kInfo) - 1) == 0);
    sodium_memzero(mac_key.data(), mac_key.size());
    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};
    randombytes_buf(nonce.data(), nonce.size());
    Bytes              ct(content.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long ct_len = 0;
    const int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        ct.data(), &ct_len, reinterpret_cast<const unsigned char*>(content.data()), content.size(),
        reinterpret_cast<const unsigned char*>(&version), sizeof(version), nullptr,
        nonce.data(), enc.data());
    sodium_memzero(enc.data(), enc.size());
    REQUIRE(rc == 0);
    ct.resize(static_cast<std::size_t>(ct_len));
    Bytes file;
    write_u64_le(file, version | (1ULL << 63));
    file.insert(file.end(), nonce.begin(), nonce.end());
    write_u32_le(file, static_cast<std::uint32_t>(ct.size()));
    file.insert(file.end(), ct.begin(), ct.end());
    write_all(path, file);
}

Packet parse(const Bytes& wire) {
    auto p = deserialize(wire);
    REQUIRE(p.has_value());
    return *p;
}

Bytes reserialize(const Packet& p) {
    auto out = serialize(p);
    REQUIRE(out.has_value());
    return *out;
}

using Mutator = std::function<void(Packet&)>;

/// Header mutations that keep the packet parseable.
std::vector<std::pair<std::string, Mutator>> header_mutations() {
    return {
        {"rotation_id +1",  [](Packet& p) { p.rotation_id += 1; }},
        {"rotation_id max", [](Packet& p) { p.rotation_id = UINT32_MAX; }},
        {"counter +1",      [](Packet& p) { p.counter += 1; }},
        {"counter max",     [](Packet& p) { p.counter = UINT64_MAX; }},
        {"counter 0",       [](Packet& p) { p.counter = 0; }},
        {"nonce bit",       [](Packet& p) { p.nonce[3] ^= 0x10; }},
        {"aad bit",         [](Packet& p) { if (p.aad.empty()) p.aad.push_back(0); else p.aad[0] ^= 1; }},
        {"aad dropped",     [](Packet& p) { p.aad.clear(); }},
    };
}

const Bytes kPlain = {'s', 'e', 'c', 'r', 'e', 't', ' ', 'p', 'a', 'y', 'l', 'o', 'a', 'd'};
const Bytes kAad   = {0xAA, 0xBB, 0xCC};

/// Receiver options for tests about unsigned packets: anonymous senders
/// must be allowed explicitly (NKX-AUD-006).
DecryptOptions anonymous() {
    return DecryptOptions{.sender_policy = SenderPolicy::AllowAnonymous};
}

/// The plaintext of a decrypt that must succeed (a copy, for comparison).
Bytes plaintext_of(const Result<DecryptedPacket>& r) {
    REQUIRE(r.has_value());
    return r->plaintext.bytes();
}

/// The fingerprint the CLI's sender line prints for a key, computed here
/// rather than by the code under test: lowercase hex BLAKE2b-256 of the
/// key bytes, as `b2sum -l 256 <pk-file>` prints it.
std::string b2sum_hex(BytesView key) {
    std::array<std::uint8_t, 32> hash{};
    REQUIRE(crypto_generichash(hash.data(), hash.size(), key.data(), key.size(), nullptr, 0) == 0);
    std::string hex;
    for (const std::uint8_t b : hash) {
        hex += "0123456789abcdef"[b >> 4];
        hex += "0123456789abcdef"[b & 15];
    }
    return hex;
}

/// The UnexpectedSigner message for a packet that @p signer signed and a
/// receiver that pinned @p pinned.
std::string signed_by_other(BytesView signer, BytesView pinned) {
    return "the packet is signed by Ed25519 key " + b2sum_hex(signer) + ", not by the pinned key " +
           b2sum_hex(pinned);
}

}  // namespace

TEST_CASE("packet v4: version byte and stale v3 packets", "[packet][security]") {
    init_once();
    REQUIRE(VERSION == 0x04);
    auto rx = gen_x25519();
    auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.aad = kAad});
    REQUIRE(wire.has_value());
    REQUIRE((*wire)[0] == 0x04);

    auto p = parse(*wire);
    p.version = 0x03;
    auto r = decrypt_packet(rx.pk, rx.sk.bytes(), reserialize(p), anonymous());
    REQUIRE_FALSE(r.has_value());
    REQUIRE(r.error().code == ErrorCode::PacketUnknownVersion);
}

TEST_CASE("packet v4: AEAD associated data covers the header", "[packet][security]") {
    init_once();
    Packet p;
    p.version = VERSION;
    p.rotation_id = 7;
    p.counter = 9;
    p.aad = kAad;
    const Bytes base = aead_associated_data(p);

    auto changed = [&](const Mutator& m) { Packet q = p; m(q); return aead_associated_data(q) != base; };
    REQUIRE(changed([](Packet& q) { q.rotation_id++; }));
    REQUIRE(changed([](Packet& q) { q.counter++; }));
    REQUIRE(changed([](Packet& q) { q.version++; }));
    REQUIRE(changed([](Packet& q) { q.eph_pk[0] ^= 1; }));
    REQUIRE(changed([](Packet& q) { q.nonce[0] ^= 1; }));
    REQUIRE(changed([](Packet& q) { q.aad.push_back(0); }));
    REQUIRE(changed([](Packet& q) { q.flags |= FLAG_HAS_RATCHET; q.ratchet_pk = std::array<std::uint8_t, 32>{}; }));
    REQUIRE(changed([](Packet& q) { q.flags |= FLAG_HAS_PQC_KEM; q.pqc_kem_type = 1; q.pqc_kem_ct = {1, 2, 3}; }));
    // Signer binding is authenticated (flag bit and field).
    REQUIRE(changed([](Packet& q) { q.flags |= FLAG_HAS_SIGNER_ED; q.signer_ed25519_pk = std::array<std::uint8_t, 32>{}; }));
    REQUIRE(changed([](Packet& q) { q.flags |= FLAG_HAS_SIGNER_PQC; q.signer_pqc_id = std::array<std::uint8_t, 32>{}; }));
    {
        Packet b1 = p; b1.flags |= FLAG_HAS_SIGNER_ED; b1.signer_ed25519_pk = std::array<std::uint8_t, 32>{};
        Packet b2 = b1; (*b2.signer_ed25519_pk)[31] ^= 1;
        REQUIRE(aead_associated_data(b1) != aead_associated_data(b2));
        Packet q1 = p; q1.flags |= FLAG_HAS_SIGNER_PQC; q1.signer_pqc_id = std::array<std::uint8_t, 32>{};
        Packet q2 = q1; (*q2.signer_pqc_id)[0] ^= 1;
        REQUIRE(aead_associated_data(q1) != aead_associated_data(q2));
        // Same 32 bytes as an Ed25519 binding vs a PQC binding: distinct AD.
        REQUIRE(aead_associated_data(b1) != aead_associated_data(q1));
    }
    // Signature bits are attached after encryption and are excluded.
    REQUIRE_FALSE(changed([](Packet& q) { q.flags |= FLAG_HAS_SIG; }));
    REQUIRE_FALSE(changed([](Packet& q) { q.flags |= FLAG_HAS_PQC_SIG; }));

    // Length prefixes make the encoding unambiguous: moving a byte between
    // the KEM ciphertext and the AAD must change the AD.
    Packet a = p; a.flags |= FLAG_HAS_PQC_KEM; a.pqc_kem_type = 1; a.pqc_kem_ct = {1, 2}; a.aad = {3};
    Packet b = p; b.flags |= FLAG_HAS_PQC_KEM; b.pqc_kem_type = 1; b.pqc_kem_ct = {1};    b.aad = {2, 3};
    REQUIRE(aead_associated_data(a) != aead_associated_data(b));
}

TEST_CASE("packet v4: unsigned X25519 packet header tampering is detected", "[packet][security][e2e]") {
    init_once();
    auto rx = gen_x25519();

    for (bool ratchet : {false, true}) {
        CAPTURE(ratchet);
        // The deprecated use_ratchet (NKX-AUD-007) is honored until the next
        // packet version, so its header field is still covered here.
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
        auto wire = encrypt_packet(rx.pk, kPlain,
                                   EncryptOptions{.aad = kAad, .rotation_id = 5, .use_ratchet = ratchet});
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
        REQUIRE(wire.has_value());
        auto ok = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, anonymous());
        REQUIRE(ok.has_value());
        REQUIRE(ok->plaintext.bytes() == kPlain);

        for (const auto& [name, mutate] : header_mutations()) {
            CAPTURE(name);
            Packet p = parse(*wire);
            mutate(p);
            auto r = decrypt_packet(rx.pk, rx.sk.bytes(), reserialize(p), anonymous());
            REQUIRE_FALSE(r.has_value());
            REQUIRE(r.error().code == ErrorCode::AeadAuthFailed);
        }
        if (ratchet) {
            Packet p = parse(*wire);
            (*p.ratchet_pk)[0] ^= 1;
            auto r = decrypt_packet(rx.pk, rx.sk.bytes(), reserialize(p), anonymous());
            REQUIRE_FALSE(r.has_value());
        }
        // Dropping the ratchet flag (and its key) must also fail.
        if (ratchet) {
            Packet p = parse(*wire);
            p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_RATCHET);
            p.ratchet_pk.reset();
            auto r = decrypt_packet(rx.pk, rx.sk.bytes(), reserialize(p), anonymous());
            REQUIRE_FALSE(r.has_value());
        }
    }
}

TEST_CASE("packet v4: every single-bit flip of the wire bytes is rejected", "[packet][security]") {
    init_once();
    auto rx = gen_x25519();
    // The deprecated use_ratchet (NKX-AUD-007) on purpose: its packets carry
    // the most header bytes.
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.aad = kAad, .use_ratchet = true});
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
    REQUIRE(wire.has_value());
    // Anonymous senders allowed, so every rejection comes from the packet.
    REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *wire, anonymous())) == kPlain);
    for (size_t i = 0; i < wire->size(); ++i) {
        for (int bit = 0; bit < 8; ++bit) {
            Bytes t = *wire;
            t[i] ^= static_cast<std::uint8_t>(1u << bit);
            auto r = decrypt_packet(rx.pk, rx.sk.bytes(), t, anonymous());
            INFO("byte " << i << " bit " << bit);
            REQUIRE_FALSE(r.has_value());
        }
    }
}

TEST_CASE("packet v4: replay tracking requires an authenticated sender", "[packet][replay][security]") {
    init_once();
    auto rx = gen_x25519();
    TempReplayDB rdb;
    auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.aad = kAad});
    REQUIRE(wire.has_value());

    // Under the default policy the missing pin is reported first.
    auto r = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, DecryptOptions{.replay_db = rdb.get()});
    REQUIRE_FALSE(r.has_value());
    REQUIRE(r.error().code == ErrorCode::SenderPolicyInvalid);

    // Anonymous senders have no identity to keep a counter for.
    auto anon = decrypt_packet(rx.pk, rx.sk.bytes(), *wire,
        DecryptOptions{.sender_policy = SenderPolicy::AllowAnonymous, .replay_db = rdb.get()});
    REQUIRE_FALSE(anon.has_value());
    REQUIRE(anon.error().code == ErrorCode::ReplaySenderUnauthenticated);
}

TEST_CASE("packet v4: replay detection with a pinned signer", "[packet][replay][e2e]") {
    init_once();
    auto rx = gen_x25519();
    MemSigner signer;
    TempReplayDB tx_db, rx_db;
    const DecryptOptions dec{.expected_signer_ed25519_pk = signer.pk(), .replay_db = rx_db.get()};

    auto p1 = encrypt_packet(rx.pk, Bytes{1}, EncryptOptions{.signer = &signer, .replay_db = tx_db.get()});
    auto p2 = encrypt_packet(rx.pk, Bytes{2}, EncryptOptions{.signer = &signer, .replay_db = tx_db.get()});
    auto p3 = encrypt_packet(rx.pk, Bytes{3}, EncryptOptions{.signer = &signer, .replay_db = tx_db.get()});
    REQUIRE((p1 && p2 && p3));
    REQUIRE(parse(*p1).counter == 1);
    REQUIRE(parse(*p3).counter == 3);

    REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *p1, dec)) == Bytes{1});
    auto again = decrypt_packet(rx.pk, rx.sk.bytes(), *p1, dec);
    REQUIRE_FALSE(again.has_value());
    REQUIRE(again.error().code == ErrorCode::ReplayDetected);

    REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *p3, dec)) == Bytes{3});
    auto stale = decrypt_packet(rx.pk, rx.sk.bytes(), *p2, dec);  // older than the high-water mark
    REQUIRE_FALSE(stale.has_value());
    REQUIRE(stale.error().code == ErrorCode::ReplayDetected);

    // Counter state survives a reopen of the database file.
    rx_db.db.reset();
    rx_db.db.emplace(rx_db.path, rx_db.key);
    const DecryptOptions dec2{.expected_signer_ed25519_pk = signer.pk(), .replay_db = rx_db.get()};
    auto after_reopen = decrypt_packet(rx.pk, rx.sk.bytes(), *p3, dec2);
    REQUIRE_FALSE(after_reopen.has_value());
    REQUIRE(after_reopen.error().code == ErrorCode::ReplayDetected);
}

TEST_CASE("packet v4: forged or corrupted packets never advance the replay counter", "[packet][replay][security]") {
    init_once();
    auto rx = gen_x25519();
    MemSigner signer;
    TempReplayDB tx_db, rx_db;
    const DecryptOptions dec{.expected_signer_ed25519_pk = signer.pk(), .replay_db = rx_db.get()};

    auto good = encrypt_packet(rx.pk, kPlain, EncryptOptions{.signer = &signer, .replay_db = tx_db.get()});
    REQUIRE(good.has_value());

    SECTION("attacker-signed packet with counter = UINT64_MAX") {
        MemSigner attacker;
        auto evil = encrypt_packet(rx.pk, Bytes{0xEE}, EncryptOptions{.signer = &attacker});
        REQUIRE(evil.has_value());
        Packet p = parse(*evil);
        p.counter = UINT64_MAX;
        p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
        p.signature.reset();
        REQUIRE(packet_io::attach_classical_signature(p, attacker, "").has_value());
        // The attacker's signature is valid, by the key the packet is bound
        // to: refused as signed by another key, before the replay check
        // (and before the AEAD, which the raised counter would fail).
        auto r = decrypt_packet(rx.pk, rx.sk.bytes(), reserialize(p), dec);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::UnexpectedSigner);
        REQUIRE(r.error().message == signed_by_other(attacker.pk(), signer.pk()));
    }
    SECTION("genuine signer, ciphertext corrupted, counter = UINT64_MAX") {
        // Re-sign so the signature is valid but the AEAD tag is not.
        Packet p = parse(*good);
        p.counter = UINT64_MAX;
        p.ciphertext.back() ^= 1;
        p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
        p.signature.reset();
        REQUIRE(packet_io::attach_classical_signature(p, signer, "").has_value());
        auto r = decrypt_packet(rx.pk, rx.sk.bytes(), reserialize(p), dec);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::AeadAuthFailed);
    }
    SECTION("genuine signer re-signs a raised counter without re-encrypting") {
        Packet p = parse(*good);
        p.counter = 1'000'000;
        p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
        p.signature.reset();
        REQUIRE(packet_io::attach_classical_signature(p, signer, "").has_value());
        auto r = decrypt_packet(rx.pk, rx.sk.bytes(), reserialize(p), dec);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::AeadAuthFailed);
    }
    // In every case the genuine packet is still accepted afterwards.
    auto r = decrypt_packet(rx.pk, rx.sk.bytes(), *good, dec);
    REQUIRE(r.has_value());
    REQUIRE(r->plaintext.bytes() == kPlain);
}

TEST_CASE("signer binding: a second trusted signer cannot re-sign another sender's packet", "[packet][replay][security][binding]") {
    // Mallory is also trusted by the receiver. She takes Alice's packet,
    // strips Alice's signature and signs it herself. The packet is bound to
    // Alice's key inside the AEAD, so it is rejected — with and without a
    // replay DB, before and after Alice's original was accepted — and it
    // never touches Mallory's (or Alice's) replay counter.
    init_once();
    auto rx = gen_x25519();
    MemSigner alice, mallory;
    TempReplayDB alice_tx, mallory_tx, rx_db;
    const auto pin = [&](MemSigner& s) {
        return DecryptOptions{.expected_signer_ed25519_pk = s.pk(), .replay_db = rx_db.get()};
    };

    auto a1 = encrypt_packet(rx.pk, Bytes{1}, EncryptOptions{.signer = &alice, .replay_db = alice_tx.get()});
    REQUIRE(a1.has_value());
    const Packet orig = parse(*a1);
    REQUIRE((orig.flags & FLAG_HAS_SIGNER_ED) != 0);
    REQUIRE(orig.signer_ed25519_pk == alice.pk());

    auto resign_as_mallory = [&](bool rewrite_binding) {
        Packet p = orig;
        p.counter = UINT64_MAX;  // would lock Mallory's scope if it were ever committed
        if (rewrite_binding) {
            p.signer_ed25519_pk = mallory.pk();
        }
        p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
        p.signature.reset();
        REQUIRE(packet_io::attach_classical_signature(p, mallory, "").has_value());
        return reserialize(p);
    };

    for (bool accepted_first : {false, true}) {
        CAPTURE(accepted_first);
        if (accepted_first) {
            REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *a1, pin(alice))) == Bytes{1});
        }
        // Binding still names Alice: rejected by the binding check.
        auto r1 = decrypt_packet(rx.pk, rx.sk.bytes(), resign_as_mallory(false), pin(mallory));
        REQUIRE_FALSE(r1.has_value());
        REQUIRE(r1.error().code == ErrorCode::SignerBindingMismatch);
        // Same without a replay DB: binding is enforced on its own.
        auto r1b = decrypt_packet(rx.pk, rx.sk.bytes(), resign_as_mallory(false),
                                  DecryptOptions{.expected_signer_ed25519_pk = mallory.pk()});
        REQUIRE_FALSE(r1b.has_value());
        REQUIRE(r1b.error().code == ErrorCode::SignerBindingMismatch);
        // Binding rewritten to Mallory: the AEAD (which covers it) fails.
        auto r2 = decrypt_packet(rx.pk, rx.sk.bytes(), resign_as_mallory(true), pin(mallory));
        REQUIRE_FALSE(r2.has_value());
        REQUIRE(r2.error().code == ErrorCode::AeadAuthFailed);
    }

    // Neither scope was burned: Mallory's genuine counter-1 packet is accepted
    // and Alice's original is still recognised as a replay.
    auto m1 = encrypt_packet(rx.pk, Bytes{9}, EncryptOptions{.signer = &mallory, .replay_db = mallory_tx.get()});
    REQUIRE(m1.has_value());
    REQUIRE(parse(*m1).counter == 1);
    REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *m1, pin(mallory))) == Bytes{9});
    auto replay = decrypt_packet(rx.pk, rx.sk.bytes(), *a1, pin(alice));
    REQUIRE_FALSE(replay.has_value());
    REQUIRE(replay.error().code == ErrorCode::ReplayDetected);

    // A packet signed by Mallory is never accepted under Alice's pin. Its
    // signature verifies under the key it is bound to, so the error names
    // Mallory's key and the pinned one.
    auto cross = decrypt_packet(rx.pk, rx.sk.bytes(), *m1, pin(alice));
    REQUIRE_FALSE(cross.has_value());
    REQUIRE(cross.error().code == ErrorCode::UnexpectedSigner);
    REQUIRE(cross.error().message == signed_by_other(mallory.pk(), alice.pk()));
}

TEST_CASE("signer binding: independent signers have independent replay counters", "[packet][replay][binding][e2e]") {
    // Before signer binding every sender to one receiver shared a counter, so
    // Bob's counter-1 packet was rejected once Alice had sent counter 5.
    init_once();
    auto rx = gen_x25519();
    MemSigner alice, bob;
    TempReplayDB alice_tx, bob_tx, rx_db;
    auto dec = [&](const Bytes& w, MemSigner& s) {
        return decrypt_packet(rx.pk, rx.sk.bytes(), w,
            DecryptOptions{.expected_signer_ed25519_pk = s.pk(), .replay_db = rx_db.get()});
    };

    std::vector<Bytes> a, b;
    for (int i = 0; i < 5; ++i) {
        a.push_back(encrypt_packet(rx.pk, Bytes{1}, EncryptOptions{.signer = &alice, .replay_db = alice_tx.get()}).value());
    }
    for (int i = 0; i < 2; ++i) {
        b.push_back(encrypt_packet(rx.pk, Bytes{2}, EncryptOptions{.signer = &bob, .replay_db = bob_tx.get()}).value());
    }
    REQUIRE(parse(a[4]).counter == 5);
    REQUIRE(parse(b[0]).counter == 1);

    REQUIRE(dec(a[4], alice).has_value());   // Alice at 5
    REQUIRE(dec(b[0], bob).has_value());     // Bob's 1 is independent
    for (int reopen = 0; reopen < 2; ++reopen) {
        CAPTURE(reopen);
        for (auto [w, s] : {std::pair{&a[4], &alice}, std::pair{&a[0], &alice}, std::pair{&b[0], &bob}}) {
            auto r = dec(*w, *s);
            REQUIRE_FALSE(r.has_value());
            REQUIRE(r.error().code == ErrorCode::ReplayDetected);
        }
        rx_db.db.reset();
        rx_db.db.emplace(rx_db.path, rx_db.key);
    }
    REQUIRE(dec(b[1], bob).has_value());     // Bob continues at 2
}

TEST_CASE("signer binding: an unbound packet signed by the pinned key is rejected", "[packet][replay][security][binding]") {
    // E.g. a packet from a sender that predates signer binding, or one whose
    // binding was stripped: a valid signature alone is not accepted.
    init_once();
    auto rx = gen_x25519();
    MemSigner alice;
    TempReplayDB tx_db, rx_db;
    const DecryptOptions dec{.expected_signer_ed25519_pk = alice.pk(), .replay_db = rx_db.get()};

    auto good = encrypt_packet(rx.pk, kPlain, EncryptOptions{.signer = &alice, .replay_db = tx_db.get()});
    REQUIRE(good.has_value());
    Packet p = parse(*good);
    p.flags &= static_cast<std::uint8_t>(~(FLAG_HAS_SIGNER_ED | FLAG_HAS_SIG));
    p.signer_ed25519_pk.reset();
    p.signature.reset();
    p.counter = UINT64_MAX;
    REQUIRE(packet_io::attach_classical_signature(p, alice, "").has_value());
    const Bytes unbound = reserialize(p);
    for (const DecryptOptions& o : {dec, DecryptOptions{.expected_signer_ed25519_pk = alice.pk()}}) {
        auto r = decrypt_packet(rx.pk, rx.sk.bytes(), unbound, o);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::SignerBindingMismatch);
    }
    // Not burned.
    REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *good, dec)) == kPlain);
}

TEST_CASE("signer binding: wire format and invariants", "[packet][binding]") {
    init_once();
    auto rx = gen_x25519();
    MemSigner alice;

    auto unsigned_wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.aad = kAad});
    REQUIRE(unsigned_wire.has_value());
    const Packet u = parse(*unsigned_wire);
    REQUIRE((u.flags & (FLAG_HAS_SIGNER_ED | FLAG_HAS_SIGNER_PQC)) == 0);
    REQUIRE_FALSE(u.signer_ed25519_pk.has_value());
    REQUIRE_FALSE(u.signer_pqc_id.has_value());

    auto signed_wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.aad = kAad, .signer = &alice});
    REQUIRE(signed_wire.has_value());
    REQUIRE(signed_wire->size() == unsigned_wire->size() + 32 + crypto_sign_BYTES);
    const Packet s = parse(*signed_wire);
    REQUIRE(s.flags == (FLAG_HAS_SIGNER_ED | FLAG_HAS_SIG));
    REQUIRE(s.signer_ed25519_pk == alice.pk());
    REQUIRE(reserialize(s) == *signed_wire);
    // A receiver that pins nothing must say so: by default it is refused.
    // When it allows anonymous senders it decrypts a bound packet whose
    // signature verifies against the bound key, and reports no identity.
    auto unpinned = decrypt_packet(rx.pk, rx.sk.bytes(), *signed_wire);
    REQUIRE_FALSE(unpinned.has_value());
    REQUIRE(unpinned.error().code == ErrorCode::SenderPolicyInvalid);
    auto anon = decrypt_packet(rx.pk, rx.sk.bytes(), *signed_wire, anonymous());
    REQUIRE(plaintext_of(anon) == kPlain);
    REQUIRE_FALSE(anon->sender.authenticated());

    SECTION("serialize rejects flag/field disagreement and unknown bits") {
        Packet a = s; a.signer_ed25519_pk.reset();
        Packet b = u; b.signer_ed25519_pk = alice.pk();
        Packet c = u; c.flags |= FLAG_HAS_SIGNER_PQC;
        Packet d = u; d.signer_pqc_id = std::array<std::uint8_t, 32>{};
        Packet e = u; e.flags |= 0x40;
        Packet f = u; f.flags |= 0x80;
        for (const Packet* q : {&a, &b, &c, &d, &e, &f}) {
            auto r = serialize(*q);
            REQUIRE_FALSE(r.has_value());
            REQUIRE(r.error().code == ErrorCode::PacketFlagInconsistent);
        }
    }
    SECTION("deserialize rejects unknown flag bits") {
        for (std::uint8_t bit : {std::uint8_t{0x40}, std::uint8_t{0x80}}) {
            Bytes w = *unsigned_wire;
            w[1] |= bit;
            auto r = deserialize(w);
            REQUIRE_FALSE(r.has_value());
            REQUIRE(r.error().code == ErrorCode::PacketFlagInconsistent);
        }
    }
    SECTION("truncated binding fields are rejected") {
        Bytes w = *signed_wire;
        // Cut inside the 32-byte signer pk that starts at offset 70.
        w.resize(80);
        auto r = deserialize(w);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::PacketTruncated);
    }
}

TEST_CASE("signer binding: every single-bit flip of a signed, bound packet is rejected", "[packet][security][binding]") {
    init_once();
    auto rx = gen_x25519();
    MemSigner alice;
    auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.aad = kAad, .signer = &alice});
    REQUIRE(wire.has_value());
    const DecryptOptions dec{.expected_signer_ed25519_pk = alice.pk()};
    REQUIRE(decrypt_packet(rx.pk, rx.sk.bytes(), *wire, dec).has_value());
    for (size_t i = 0; i < wire->size(); ++i) {
        for (int bit = 0; bit < 8; ++bit) {
            Bytes t = *wire;
            t[i] ^= static_cast<std::uint8_t>(1u << bit);
            INFO("byte " << i << " bit " << bit);
            REQUIRE_FALSE(decrypt_packet(rx.pk, rx.sk.bytes(), t, dec).has_value());
        }
    }
}

namespace {
/// Signs with one key but reports another (or none) as its public key.
class LyingSigner final : public HSMInterface {
  public:
    explicit LyingSigner(std::optional<std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>> reported)
        : reported_{reported} {}
    std::array<std::uint8_t, crypto_sign_BYTES> sign(BytesView data) override { return real_.sign(data); }
    std::optional<std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>> get_public_key() override { return reported_; }
    bool has_key(const std::string&) override { return true; }
    std::vector<std::uint8_t> generate_random(std::size_t n) override { return real_.generate_random(n); }
    bool is_healthy() override { return true; }

  private:
    MemSigner real_;
    std::optional<std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>> reported_;
};
}  // namespace

TEST_CASE("signer binding: encrypt refuses a signer whose public key is wrong or missing", "[packet][binding]") {
    init_once();
    auto rx = gen_x25519();
    MemSigner other;

    LyingSigner wrong{other.pk()};
    auto r1 = encrypt_packet(rx.pk, kPlain, EncryptOptions{.signer = &wrong});
    REQUIRE_FALSE(r1.has_value());
    REQUIRE(r1.error().code == ErrorCode::SignerBindingMismatch);

    LyingSigner none{std::nullopt};
    auto r2 = encrypt_packet(rx.pk, kPlain, EncryptOptions{.signer = &none});
    REQUIRE_FALSE(r2.has_value());
    REQUIRE(r2.error().code == ErrorCode::HsmKeyNotFound);
}

TEST_CASE("packet v4: replay counters are scoped per session id", "[packet][replay][security]") {
    init_once();
    auto rx = gen_x25519();
    MemSigner alice;
    // Independent sender DBs so both sessions start at counter 1.
    TempReplayDB tx1, tx2, rx_db;
    // Includes bytes that would break a naive "k:v<newline>" key encoding
    // and the "-" placeholder used for "no session".
    const std::string sid_a = "sess\n1:&sid=x";
    const std::string sid_b = "-";

    auto pa = encrypt_packet(rx.pk, Bytes{1}, EncryptOptions{.signer = &alice, .replay_db = tx1.get(), .session_id = sid_a});
    auto pb = encrypt_packet(rx.pk, Bytes{2}, EncryptOptions{.signer = &alice, .replay_db = tx2.get(), .session_id = sid_b});
    auto pn = encrypt_packet(rx.pk, Bytes{3}, EncryptOptions{.signer = &alice, .replay_db = tx2.get()});
    REQUIRE((pa && pb && pn));
    REQUIRE(parse(*pa).counter == 1);
    REQUIRE(parse(*pb).counter == 1);

    auto dec = [&](const Bytes& w, const std::string& sid) {
        return decrypt_packet(rx.pk, rx.sk.bytes(), w, DecryptOptions{
            .expected_signer_ed25519_pk = alice.pk(), .replay_db = rx_db.get(), .session_id = sid});
    };
    REQUIRE(dec(*pa, sid_a).has_value());
    REQUIRE(dec(*pb, sid_b).has_value());   // same counter, different session: accepted
    REQUIRE(dec(*pn, "").has_value());      // "no session" does not collide with "-"

    // Each session rejects its own replay — also after reopening the DB file.
    for (int reopen = 0; reopen < 2; ++reopen) {
        CAPTURE(reopen);
        auto ra = dec(*pa, sid_a);
        REQUIRE_FALSE(ra.has_value());
        REQUIRE(ra.error().code == ErrorCode::ReplayDetected);
        auto rb = dec(*pb, sid_b);
        REQUIRE_FALSE(rb.has_value());
        REQUIRE(rb.error().code == ErrorCode::ReplayDetected);
        rx_db.db.reset();
        rx_db.db.emplace(rx_db.path, rx_db.key);
    }
}

TEST_CASE("packet v4: concurrent decrypts of one packet accept it exactly once", "[packet][replay][security]") {
    init_once();
    auto rx = gen_x25519();
    MemSigner signer;
    TempReplayDB tx_db, rx_db;
    const DecryptOptions dec{.expected_signer_ed25519_pk = signer.pk(), .replay_db = rx_db.get()};

    for (int round = 0; round < 20; ++round) {
        auto w = encrypt_packet(rx.pk, Bytes{static_cast<std::uint8_t>(round)},
                                EncryptOptions{.signer = &signer, .replay_db = tx_db.get()});
        REQUIRE(w.has_value());
        std::atomic<int> accepted{0}, replayed{0}, other{0};
        std::vector<std::thread> threads;
        for (int t = 0; t < 8; ++t) {
            threads.emplace_back([&] {
                auto r = decrypt_packet(rx.pk, rx.sk.bytes(), *w, dec);
                if (r.has_value()) ++accepted;
                else if (r.error().code == ErrorCode::ReplayDetected) ++replayed;
                else ++other;
            });
        }
        for (auto& th : threads) th.join();
        REQUIRE(accepted.load() == 1);
        REQUIRE(replayed.load() == 7);
        REQUIRE(other.load() == 0);
    }
}

TEST_CASE("packet v4: concurrent senders never reuse a counter",
          "[packet][replay][security][regression]") {
    // With a replay DB the sender read the counter and wrote counter + 1
    // under two separate locks, so two threads could both read n and both
    // send n + 1 (or even write back a lower value than another thread had
    // already sent): the receiver then drops genuine packets as replays.
    init_once();
    auto rx = gen_x25519();
    // The old race showed up in about half of such rounds (8 senders x 8
    // packets): 12 rounds catch it all but certainly.
    constexpr int kRounds    = 12;
    constexpr int kSenders   = 8;
    constexpr int kPerSender = 8;

    SECTION("sharing a replay DB: every counter from 1 to N exactly once") {
        TempReplayDB tx_db;
        const auto all = counters_from_concurrent_senders(kRounds, kSenders, kPerSender, [&] {
            return encrypt_packet(rx.pk, kPlain, EncryptOptions{.replay_db = tx_db.get()});
        });
        REQUIRE(all == one_to(kRounds * kSenders * kPerSender));
    }
    SECTION("without a replay DB: the process-wide clock counter") {
        const auto all = counters_from_concurrent_senders(1, kSenders, kPerSender, [&] {
            return encrypt_packet(rx.pk, kPlain, EncryptOptions{});
        });
        REQUIRE(all.size() == kSenders * kPerSender);
    }
}

TEST_CASE("packet v4: without a replay DB the sender's counters strictly increase",
          "[packet][replay][regression]") {
    // The sender drew a random 64-bit counter, so a receiver that enforces
    // increasing counters accepted only about ln(n) of n packets.
    init_once();
    auto rx = gen_x25519();
    constexpr int kPackets = 64;

    SECTION("unsigned packets: microseconds since the Unix epoch, increasing") {
        const std::uint64_t before = unix_micros();
        std::vector<std::uint64_t> counters;
        for (int i = 0; i < kPackets; ++i) {
            auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.aad = kAad});
            REQUIRE(wire.has_value());
            REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *wire, anonymous())) == kPlain);
            counters.push_back(parse(*wire).counter);
        }
        REQUIRE(strictly_increasing(counters));
        // A receiver's high-water mark takes every one of them.
        TempReplayDB receiver;
        for (const std::uint64_t c : counters) {
            REQUIRE(receiver.get()->advance_scoped("rx", std::string("snd"), std::nullopt, c));
        }
        // Never behind the clock, so a restarted sender starts above the
        // counters its previous run sent (if the clock did not go back).
        REQUIRE(counters.front() >= before);
        REQUIRE(counters.back() < unix_micros() + 60'000'000);
    }
    SECTION("signed packets to a receiver that tracks replays: all accepted") {
        MemSigner signer;
        TempReplayDB rx_db;
        const DecryptOptions dec{.expected_signer_ed25519_pk = signer.pk(), .replay_db = rx_db.get()};
        for (int i = 0; i < kPackets; ++i) {
            CAPTURE(i);
            const Bytes msg{static_cast<std::uint8_t>(i)};
            auto wire = encrypt_packet(rx.pk, msg, EncryptOptions{.signer = &signer});
            REQUIRE(wire.has_value());
            auto r = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, dec);
            REQUIRE(r.has_value());
            REQUIRE(r->plaintext.bytes() == msg);
        }
    }
}

TEST_CASE("packet v4: a tracking receiver prints nothing for clock counters",
          "[packet][replay][regression]") {
    // Review RC-7 / XC-7: the receiver wrote "WARNING: Large counter gap
    // detected" to std::cerr whenever a counter jumped by more than 1000.
    // With clock counters (microseconds since the epoch: every sender
    // without a DB) that was the first packet of every scope and every
    // packet sent 1 ms or more after the previous one, so library code
    // printed it on almost every packet and it flagged nothing.
    init_once();
    auto         rx = gen_x25519();
    MemSigner    signer;
    TempReplayDB rx_db;
    const DecryptOptions dec{.expected_signer_ed25519_pk = signer.pk(), .replay_db = rx_db.get()};
    const CerrCapture    cerr;
    for (int i = 0; i < 3; ++i) {
        CAPTURE(i);
        auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.signer = &signer});
        REQUIRE(wire.has_value());
        REQUIRE(decrypt_packet(rx.pk, rx.sk.bytes(), *wire, dec).has_value());
        std::this_thread::sleep_for(std::chrono::milliseconds{2});  // A gap of over 1000 µs.
    }
    REQUIRE(cerr.text().empty());
}

TEST_CASE("ReplayDB: a failed persist rolls the counter back", "[replay]") {
    init_once();
    TempReplayDB t;
    REQUIRE(t.get()->advance_scoped("rx", std::nullopt, std::nullopt, 5));
    block_store_path(t.path);
    REQUIRE_THROWS(t.get()->advance_scoped("rx", std::nullopt, std::nullopt, 9));
    REQUIRE(t.get()->get_scoped("rx", std::nullopt, std::nullopt) == 5);
    REQUIRE_THROWS(t.get()->advance_scoped("rx", std::string("new"), std::nullopt, 1));
    REQUIRE(t.get()->get_scoped("rx", std::string("new"), std::nullopt) == 0);
    REQUIRE(stray_temp_files(t.path).empty());  // The failed writes cleaned up after themselves.
    std::filesystem::remove_all(t.path);
    REQUIRE(t.get()->advance_scoped("rx", std::nullopt, std::nullopt, 9));
    REQUIRE(t.get()->get_scoped("rx", std::nullopt, std::nullopt) == 9);
    t.db.reset();
    t.db.emplace(t.path, t.key);
    REQUIRE(t.get()->get_scoped("rx", std::nullopt, std::nullopt) == 9);
    REQUIRE(t.get()->get_scoped("rx", std::string("new"), std::nullopt) == 0);
}

TEST_CASE("ReplayDB: a second holder of the store waits, then is refused",
          "[replay][security][regression]") {
    // Review RC-1 / NKX-AUD-005: nothing kept two processes, or two objects,
    // off one store. Both loaded the same counters, so both accepted the
    // same packet, and each write discarded the other's updates. The lock
    // belongs to the open file, so a second object in this process stands
    // in for a second process.
    init_once();
    using Catch::Matchers::ContainsSubstring;
    TempReplayDB t;
    REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::nullopt, 5));

    const auto started = std::chrono::steady_clock::now();
    REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key), ContainsSubstring("in use by another process"));
    CHECK(std::chrono::steady_clock::now() - started >= std::chrono::seconds{4});  // It waited.
    CHECK(std::filesystem::exists(lock_path(t.path)));
    // The holder is unaffected, and still the only writer.
    REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::nullopt, 6));

    // A holder that lets go within the wait hands the store over.
    t.db.reset();
    std::atomic<bool> holder_failed{false};
    std::latch        held{1};
    std::jthread      holder{[&] {
        std::optional<ReplayDB> mine;
        try {
            mine.emplace(t.path, t.key);
        } catch (...) {
            holder_failed = true;
        }
        held.count_down();
        std::this_thread::sleep_for(std::chrono::milliseconds{300});
    }};  // `mine`, and with it the lock, goes when the thread ends.
    held.wait();
    REQUIRE_FALSE(holder_failed.load());
    const auto waited_from = std::chrono::steady_clock::now();
    t.db.emplace(t.path, t.key);
    CHECK(std::chrono::steady_clock::now() - waited_from >= std::chrono::milliseconds{150});
    REQUIRE(t.get()->get_scoped("rx", std::string("snd"), std::nullopt) == 6);
}

TEST_CASE("ReplayDB: a foreign file at the old fixed temp path cannot hurt the store",
          "[replay][security][regression]") {
    // Review RC-1: every write went through the fixed "<db>.tmp". When the
    // rename failed (on Windows whenever another handle had "<db>.tmp"
    // open), a fallback deleted the live store and renamed again, so a
    // second failure left no store at all. Each write now uses a file of its
    // own and never touches "<db>.tmp".
    init_once();
    TempReplayDB t;
    REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::nullopt, 5));
    const std::filesystem::path old_tmp = t.path.string() + ".tmp";
    const RemoveOnExit          cleanup{{old_tmp}};
    {
        std::ofstream other{old_tmp, std::ios::binary};  // Held open by "another writer".
        REQUIRE(other.good());
        REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::nullopt, 6));
        REQUIRE(std::filesystem::exists(t.path));
    }
    t.db.reset();
    t.db.emplace(t.path, t.key);
    REQUIRE(t.get()->get_scoped("rx", std::string("snd"), std::nullopt) == 6);
    const auto strays = stray_temp_files(t.path);  // Only the foreign file itself.
    REQUIRE(strays.size() == 1);
    REQUIRE(strays.front().filename() == old_tmp.filename());
}

TEST_CASE("ReplayDB: the external counter is never lowered", "[replay][security][regression]") {
    // Review RC-1: interleaved writers lowered the counter (3 -> 2), so an
    // older copy of the store passed the rollback check again. A counter
    // ahead of the open store was raised by someone else; the write is
    // refused before the store changes.
    init_once();
    using Catch::Matchers::ContainsSubstring;
    TempReplayDB t;
    t.db.reset();
    std::filesystem::remove(t.path);
    const std::filesystem::path ctr = t.path.string() + ".ctr";
    const RemoveOnExit          cleanup{{ctr}};
    {
        ReplayDB db(t.path, t.key, ctr, ReplayDbOpen::CreateNew);
        REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 1));
        REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 2));
    }
    REQUIRE(read_counter(ctr) == 3);
    const Bytes before = read_all(t.path);

    ReplayDB db(t.path, t.key, ctr);
    write_counter(ctr, 10);  // Raised behind the open store's back.
    REQUIRE_THROWS_WITH(db.advance_scoped("rx", std::string("snd"), std::nullopt, 3),
                        ContainsSubstring("ahead"));
    CHECK(read_counter(ctr) == 10);
    CHECK(read_all(t.path) == before);  // Refused before the store changed.
    CHECK(db.get_scoped("rx", std::string("snd"), std::nullopt) == 2);
    CHECK(stray_temp_files(t.path).empty());
    CHECK(stray_temp_files(ctr).empty());
}

TEST_CASE("ReplayDB: advance_scoped is strictly monotonic and persistent", "[replay]") {
    init_once();
    TempReplayDB t;
    ReplayDB& db = *t.get();
    REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 5));
    REQUIRE_FALSE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 5));
    REQUIRE_FALSE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 4));
    REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 6));
    REQUIRE(db.advance_scoped("rx", std::string("other"), std::nullopt, 1));  // independent scope
    REQUIRE(db.get_scoped("rx", std::string("snd"), std::nullopt) == 6);
    REQUIRE_FALSE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 0));

    t.db.reset();
    t.db.emplace(t.path, t.key);
    REQUIRE(t.get()->get_scoped("rx", std::string("snd"), std::nullopt) == 6);
    REQUIRE(t.get()->get_scoped("rx", std::string("other"), std::nullopt) == 1);
}

TEST_CASE("ReplayDB: survives many write/reopen cycles", "[replay][regression]") {
    // Regression: load() kept the on-disk MSB "encrypted" marker in the
    // in-memory version, so the second persist after a reopen authenticated
    // the wrong version and the third open failed with "db decrypt failed".
    init_once();
    TempReplayDB t;
    for (std::uint64_t i = 1; i <= 10; ++i) {
        REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::nullopt, i));
        t.db.reset();
        REQUIRE_NOTHROW(t.db.emplace(t.path, t.key));
        REQUIRE(t.get()->get_scoped("rx", std::string("snd"), std::nullopt) == i);
    }
}

TEST_CASE("ReplayDB: corrupted files are rejected without crashing", "[replay][security]") {
    init_once();
    TempReplayDB t;
    REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::nullopt, 3));
    t.db.reset();
    std::vector<std::uint8_t> raw;
    {
        std::ifstream f(t.path, std::ios::binary);
        raw.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    }
    REQUIRE(raw.size() > 36);
    auto write = [&](const std::vector<std::uint8_t>& bytes) {
        std::ofstream f(t.path, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    };
    // ct_len smaller than the Poly1305 tag (previously an unsigned underflow).
    for (std::uint32_t ct_len : {0u, 1u, 15u}) {
        auto bad = raw;
        bad.resize(36 + ct_len);
        bad[32] = static_cast<std::uint8_t>(ct_len); bad[33] = 0; bad[34] = 0; bad[35] = 0;
        write(bad);
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key), Catch::Matchers::ContainsSubstring("too short"));
    }
    // Any bit flip in the stored file is detected.
    for (size_t i = 0; i < raw.size(); ++i) {
        auto bad = raw;
        bad[i] ^= 0x01;
        write(bad);
        INFO("byte " << i);
        REQUIRE_THROWS(ReplayDB(t.path, t.key));
    }
    write(raw);
    REQUIRE_NOTHROW(ReplayDB(t.path, t.key));
}

TEST_CASE("ReplayDB: a legacy length field that wraps 32-bit arithmetic is rejected",
          "[replay][security][regression]") {
    // NKX-AUD-033: the legacy-layout bounds check summed 8 + 4 + json_len + 32
    // in 32-bit unsigned arithmetic. json_len = 0xFFFFFFD4 wraps the sum to 0,
    // so the check passed and the MAC computation read ~4 GiB past a 16-byte
    // buffer (segfault).
    init_once();
    TempReplayDB t;
    t.db.reset();
    for (const std::uint32_t json_len : {0xFFFFFFD4u, 0xFFFFFFE4u, 0xFFFFFFFFu}) {
        std::vector<std::uint8_t> bad(16, 0);
        bad[0] = 1;  // Version 1 with the MSB clear: legacy (unencrypted) layout.
        for (int i = 0; i < 4; ++i) bad[8 + i] = static_cast<std::uint8_t>(json_len >> (8 * i));
        {
            std::ofstream f(t.path, std::ios::binary | std::ios::trunc);
            f.write(reinterpret_cast<const char*>(bad.data()), static_cast<std::streamsize>(bad.size()));
        }
        INFO("json_len " << json_len);
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key), Catch::Matchers::ContainsSubstring("truncated"));
    }
}

TEST_CASE("ReplayDB: a missing store is refused, never silently recreated",
          "[replay][security][regression]") {
    // NKX-AUD-004: deleting the DB file used to reset every counter to zero,
    // so all previously processed packets were accepted again.
    init_once();
    TempReplayDB t;
    REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::nullopt, 7));
    t.db.reset();
    std::filesystem::remove(t.path);
    REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key), Catch::Matchers::ContainsSubstring("not found"));
}

TEST_CASE("ReplayDB: CreateNew refuses to overwrite; a missing MAC key file is an error",
          "[replay][security]") {
    init_once();
    TempReplayDB t;  // Created by the fixture.
    t.db.reset();
    REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, std::nullopt, ReplayDbOpen::CreateNew),
                        Catch::Matchers::ContainsSubstring("already exists"));
    REQUIRE_NOTHROW(ReplayDB(t.path, t.key));  // ExistingOnly still opens it.
    REQUIRE_THROWS_WITH(ReplayDB(t.path, std::filesystem::path(t.key.string() + ".missing")),
                        Catch::Matchers::ContainsSubstring("MAC key file not found"));
}

TEST_CASE("ReplayDB: the MAC key file must hold exactly the key", "[replay][security]") {
    // The key is read straight into its own storage, and never more than
    // one byte past it, whatever the file is.
    init_once();
    using Catch::Matchers::ContainsSubstring;
    TempReplayDB t;
    t.db.reset();
    const Bytes                 key   = read_all(t.key);
    const std::filesystem::path other = t.key.string() + ".alt";
    const RemoveOnExit          cleanup{{other}};
    for (const std::size_t size : {std::size_t{0}, std::size_t{31}, std::size_t{33}, std::size_t{1} << 20}) {
        CAPTURE(size);
        Bytes bytes = key;
        bytes.resize(size, 0x5A);
        write_all(other, bytes);
        REQUIRE_THROWS_WITH(ReplayDB(t.path, other), ContainsSubstring("mac key size mismatch"));
    }
#ifndef _WIN32
    // An endless device: read_all() grew its buffer until memory ran out (CLI-5).
    REQUIRE_THROWS_WITH(ReplayDB(t.path, std::filesystem::path{"/dev/zero"}),
                        ContainsSubstring("mac key size mismatch"));
#endif
    write_all(other, key);
    REQUIRE_NOTHROW(ReplayDB(t.path, other));
}

TEST_CASE("ReplayDB: oversized store and counter files are refused before they are read",
          "[replay][security][regression]") {
    // CLI-5 / XC-6: the store and the counter file went through the
    // uncapped read_all(), which reads a huge file whole and a pipe or a
    // device until memory runs out. A counter file holds exactly 8 bytes,
    // and a store never more than its documented 64 MiB, which no write may
    // exceed either.
    init_once();
    using Catch::Matchers::ContainsSubstring;
    constexpr std::uintmax_t kStoreCap = std::uintmax_t{64} * 1024 * 1024;  // ReplayDB::kMaxFileBytes
    TempReplayDB t;
    t.db.reset();
    std::filesystem::remove(t.path);
    const std::filesystem::path ctr = t.path.string() + ".ctr";
    const RemoveOnExit          cleanup{{ctr}};
    { const ReplayDB created(t.path, t.key, ctr, ReplayDbOpen::CreateNew); }
    const Bytes store = read_all(t.path);

    SECTION("a counter file longer than 8 bytes") {
        Bytes longer = read_all(ctr);
        longer.push_back(0);
        write_all(ctr, longer);
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, ctr), ContainsSubstring("8-byte limit"));
    }
    SECTION("a counter file shorter than 8 bytes") {
        write_all(ctr, Bytes(7, 0));
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, ctr), ContainsSubstring("corrupted"));
    }
    SECTION("a store file over the cap") {
        std::filesystem::resize_file(t.path, kStoreCap + 1);
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, ctr), ContainsSubstring("limit"));
        write_all(t.path, store);
        REQUIRE_NOTHROW(ReplayDB(t.path, t.key, ctr));
    }
    SECTION("a write that would take the store over the cap") {
        ReplayDB          db(t.path, t.key, ctr);
        const std::string huge(static_cast<std::size_t>(kStoreCap), 'a');
        REQUIRE_THROWS_WITH(db.advance_scoped("rx", std::string("snd"), huge, 1),
                            ContainsSubstring("limit"));
        CHECK(read_all(t.path) == store);
        REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 1));
    }
}

TEST_CASE("ReplayDB: a refused open leaves no copy of the MAC or encryption key behind",
          "[replay][security][regression]") {
    // Review RC-3 / XC-4: the keys were plain std::array members that only
    // ~ReplayDB wiped, and no destructor runs for an object whose
    // constructor throws. Every refused open (CreateNew on an existing
    // store, a counter-bound store without its counter, a MAC failure, ...)
    // left both keys in the storage the object was built in: here an
    // std::optional, as in the CLI.
    init_once();
    using Catch::Matchers::ContainsSubstring;
    TempReplayDB t;
    t.db.reset();
    const Bytes mac = read_all(t.key);
    REQUIRE(mac.size() == crypto_generichash_KEYBYTES);
    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_KEYBYTES> enc{};
    static constexpr char kInfo[] = "replaydb-enc";
    REQUIRE(crypto_generichash(enc.data(), enc.size(), mac.data(), mac.size(),
                               reinterpret_cast<const unsigned char*>(kInfo), sizeof(kInfo) - 1) == 0);

    std::optional<ReplayDB> slot;
    // True when the bytes of `slot` contain `secret` anywhere.
    const auto slot_holds = [&slot](std::span<const std::uint8_t> secret) {
        const auto* first = reinterpret_cast<const std::uint8_t*>(&slot);
        const Bytes bytes(first, first + sizeof(slot));
        return !std::ranges::search(bytes, secret).empty();
    };

    // The scan finds the keys while an object holds them.
    slot.emplace(t.path, t.key);
    REQUIRE(slot_holds(mac));
    REQUIRE(slot_holds(enc));
    slot.reset();
    REQUIRE_FALSE(slot_holds(mac));
    REQUIRE_FALSE(slot_holds(enc));

    REQUIRE_THROWS_WITH(slot.emplace(t.path, t.key, std::nullopt, ReplayDbOpen::CreateNew),
                        ContainsSubstring("already exists"));
    CHECK_FALSE(slot_holds(mac));
    CHECK_FALSE(slot_holds(enc));

    std::filesystem::remove(t.path);
    const std::filesystem::path ctr = t.path.string() + ".ctr";
    const RemoveOnExit          cleanup{{ctr}};
    { const ReplayDB bound(t.path, t.key, ctr, ReplayDbOpen::CreateNew); }
    REQUIRE_THROWS_WITH(slot.emplace(t.path, t.key), ContainsSubstring("bound"));
    CHECK_FALSE(slot_holds(mac));
    CHECK_FALSE(slot_holds(enc));
}

TEST_CASE("ReplayDB: with an external counter a deleted store cannot be recreated",
          "[replay][security][regression]") {
    init_once();
    TempReplayDB t;
    t.db.reset();
    std::filesystem::remove(t.path);
    const std::filesystem::path ctr = t.path.string() + ".ctr";
    {
        ReplayDB db(t.path, t.key, ctr, ReplayDbOpen::CreateNew);
        REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 3));
    }
    std::filesystem::remove(t.path);  // The attacker deletes the store and keeps the counter.
    CHECK_THROWS_WITH(ReplayDB(t.path, t.key, ctr), Catch::Matchers::ContainsSubstring("not found"));
    CHECK_THROWS_WITH(ReplayDB(t.path, t.key, ctr, ReplayDbOpen::CreateNew),
                      Catch::Matchers::ContainsSubstring("rollback"));
    CHECK_FALSE(std::filesystem::exists(t.path));  // The refused creation left nothing behind.
    std::filesystem::remove(ctr);
}

TEST_CASE("ReplayDB: a failed external-counter write fails the operation",
          "[replay][security]") {
    // The counter update used to be wrapped in catch(...) and only logged, so
    // rollback detection silently stopped working.
    init_once();
    TempReplayDB t;
    t.db.reset();
    std::filesystem::remove(t.path);
    const auto unwritable = std::filesystem::path(t.path.string() + ".nodir") / "ctr.bin";
    REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, unwritable, ReplayDbOpen::CreateNew),
                        Catch::Matchers::ContainsSubstring("counter"));
    // The failed creation leaves no store behind. It used to leave one, so a
    // retry after fixing the counter path failed with "already exists".
    REQUIRE_FALSE(std::filesystem::exists(t.path));
    REQUIRE(stray_temp_files(t.path).empty());
}

TEST_CASE("ReplayDB: CreateNew never exposes an empty or partial store",
          "[replay][security][regression]") {
    // Review RC-4: CreateNew claimed the final path with O_EXCL and filled
    // it only at the end, after writing the external counter. A crash, kill
    // or power cut in between left an empty file there, which then blocked
    // both opening ("db too small or corrupted") and re-initialising
    // ("already exists") until someone deleted it by hand. An observer that
    // polls the path stands in for the crash: whatever it sees is what a
    // crash at that moment would leave behind.
    init_once();
    for (int round = 0; round < 20; ++round) {
        CAPTURE(round);
        TempReplayDB t;
        t.db.reset();
        std::filesystem::remove(t.path);
        const std::filesystem::path ctr = t.path.string() + ".ctr";
        const RemoveOnExit          cleanup{{ctr}};

        std::atomic<bool> done{false};
        std::uintmax_t    smallest = std::numeric_limits<std::uintmax_t>::max();  // Observer only, until join.
        std::latch        polling{1};
        std::jthread      observer{[&] {
            polling.count_down();
            while (!done.load()) {
                std::error_code      ec;
                const std::uintmax_t size = std::filesystem::file_size(t.path, ec);
                if (!ec) smallest = std::min(smallest, size);
            }
        }};
        polling.wait();
        { const ReplayDB created(t.path, t.key, ctr, ReplayDbOpen::CreateNew); }
        done = true;
        observer.join();
        REQUIRE(smallest >= std::filesystem::file_size(t.path));
        REQUIRE(stray_temp_files(t.path).empty());
    }

    // All that a crash can leave behind now is a temporary file, which
    // blocks nothing.
    TempReplayDB t;
    t.db.reset();
    std::filesystem::remove(t.path);
    const std::filesystem::path stray = t.path.string() + ".tmp-0123456789abcdef";
    const RemoveOnExit          cleanup{{stray}};
    write_all(stray, Bytes(40, 0xAB));
    REQUIRE_NOTHROW(ReplayDB(t.path, t.key, std::nullopt, ReplayDbOpen::CreateNew));
    REQUIRE_NOTHROW(ReplayDB(t.path, t.key));
}

TEST_CASE("ReplayDB: next_scoped hands out each value once and rolls back on failure",
          "[replay]") {
    init_once();
    TempReplayDB t;
    ReplayDB& db = *t.get();
    REQUIRE(db.next_scoped("tx", std::nullopt, std::nullopt) == 1);
    REQUIRE(db.next_scoped("tx", std::nullopt, std::nullopt) == 2);
    REQUIRE(db.next_scoped("tx", std::string("snd"), std::nullopt) == 1);  // Independent scope.
    // The receiver-only scope is the key get()/set() use, so sender DBs
    // written by the old get-then-set code continue their sequence.
    REQUIRE(db.get("tx") == 2);

    block_store_path(t.path);
    REQUIRE_THROWS(db.next_scoped("tx", std::nullopt, std::nullopt));
    REQUIRE_THROWS(db.next_scoped("new", std::nullopt, std::nullopt));
    std::filesystem::remove_all(t.path);
    REQUIRE(db.get("tx") == 2);
    REQUIRE(db.get("new") == 0);
    REQUIRE(db.next_scoped("tx", std::nullopt, std::nullopt) == 3);

    // An exhausted scope is refused instead of wrapping to 0.
    db.set("max", UINT64_MAX);
    REQUIRE_THROWS_AS(db.next_scoped("max", std::nullopt, std::nullopt), std::overflow_error);
    REQUIRE(db.get("max") == UINT64_MAX);

    t.db.reset();
    t.db.emplace(t.path, t.key);
    REQUIRE(t.get()->next_scoped("tx", std::nullopt, std::nullopt) == 4);
}

TEST_CASE("ReplayDB: a counter-bound store refuses to open without its counter",
          "[replay][security][regression]") {
    // A store created with an external counter could be reopened without
    // one, which silently switched rollback detection off: restore an older
    // copy, leave out --tpm-counter, and old packets were accepted again.
    init_once();
    using Catch::Matchers::ContainsSubstring;
    TempReplayDB t;
    t.db.reset();
    std::filesystem::remove(t.path);
    const std::filesystem::path ctr    = t.path.string() + ".ctr";
    const std::filesystem::path backup = t.path.string() + ".ctr.bak";
    const RemoveOnExit cleanup{{ctr, backup}};
    {
        ReplayDB db(t.path, t.key, ctr, ReplayDbOpen::CreateNew);
        REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 3));
    }

    SECTION("no counter path") {
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key),
                            ContainsSubstring("bound to an external monotonic counter"));
    }
    SECTION("counter file deleted") {
        std::filesystem::rename(ctr, backup);
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, ctr), ContainsSubstring("counter file is missing"));
        std::filesystem::rename(backup, ctr);
        REQUIRE_NOTHROW(ReplayDB(t.path, t.key, ctr));
    }
    SECTION("an older copy restored: caught with the counter, refused without it") {
        const Bytes older = read_all(t.path);
        {
            ReplayDB db(t.path, t.key, ctr);
            REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 10));
        }
        write_all(t.path, older);
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, ctr), ContainsSubstring("rollback"));
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key), ContainsSubstring("bound"));
    }
    SECTION("with its counter it opens, and stays bound across writes") {
        {
            ReplayDB db(t.path, t.key, ctr);
            REQUIRE(db.get_scoped("rx", std::string("snd"), std::nullopt) == 3);
            REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 4));
        }
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key), ContainsSubstring("bound"));
    }
    SECTION("an unbound store is bound by its first write with a counter") {
        TempReplayDB u;  // Created without a counter: opens without one, as before.
        u.db.reset();
        const std::filesystem::path uctr = u.path.string() + ".ctr";
        const RemoveOnExit ucleanup{{uctr}};
        REQUIRE_NOTHROW(ReplayDB(u.path, u.key));
        write_counter(uctr, 0);  // An existing store never gets its counter file made for it.
        REQUIRE_NOTHROW(ReplayDB(u.path, u.key, uctr));  // Opening alone writes nothing.
        REQUIRE_NOTHROW(ReplayDB(u.path, u.key));
        {
            ReplayDB db(u.path, u.key, uctr);
            REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 1));
        }
        REQUIRE(read_counter(uctr) == 2);  // Created as version 1, written once.
        REQUIRE_THROWS_WITH(ReplayDB(u.path, u.key), ContainsSubstring("bound"));
        REQUIRE_NOTHROW(ReplayDB(u.path, u.key, uctr));
    }
}

TEST_CASE("ReplayDB: a configured counter whose file is missing is refused, never re-created",
          "[replay][security][regression]") {
    // Review RC-2 / XC-3: with a counter path set but its file missing, the
    // version check was skipped, an unbound store opened, and its next
    // write re-created the counter at the store's own version. So a copy
    // from before the binding, restored with the counter file deleted,
    // opened, accepted old packets again and reset the counter to its own
    // older version.
    init_once();
    using Catch::Matchers::ContainsSubstring;
    TempReplayDB t;  // Unbound, version 1.
    REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::nullopt, 5));
    t.db.reset();
    const Bytes                 unbound_copy = read_all(t.path);  // A backup from before the counter.
    const std::filesystem::path ctr          = t.path.string() + ".ctr";
    const RemoveOnExit          cleanup{{ctr}};

    REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, ctr), ContainsSubstring("counter file is missing"));
    REQUIRE_FALSE(std::filesystem::exists(ctr));

    write_counter(ctr, 0);
    {
        ReplayDB db(t.path, t.key, ctr);
        REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 9));  // Binds the store.
    }
    REQUIRE(read_counter(ctr) == 3);
    const Bytes bound_copy = read_all(t.path);

    SECTION("a pre-binding copy restored, the counter file deleted") {
        write_all(t.path, unbound_copy);
        std::filesystem::remove(ctr);
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, ctr), ContainsSubstring("counter file is missing"));
        REQUIRE_FALSE(std::filesystem::exists(ctr));
        REQUIRE(read_all(t.path) == unbound_copy);
    }
    SECTION("the counter file deleted while the store is open") {
        ReplayDB db(t.path, t.key, ctr);
        std::filesystem::remove(ctr);
        REQUIRE_THROWS_WITH(db.advance_scoped("rx", std::string("snd"), std::nullopt, 10),
                            ContainsSubstring("counter file is missing"));
        REQUIRE_FALSE(std::filesystem::exists(ctr));
        REQUIRE(read_all(t.path) == bound_copy);
        REQUIRE(db.get_scoped("rx", std::string("snd"), std::nullopt) == 9);
    }
}

TEST_CASE("ReplayDB: stores without metadata open as before; unknown metadata is refused",
          "[replay][compat]") {
    init_once();
    using Catch::Matchers::ContainsSubstring;
    TempReplayDB t;
    t.db.reset();
    // A store as every earlier version wrote it: counter lines only.
    write_store_v1(t.path, t.key, 5, "rx=peer&snd=-&sid=-:9\n");
    {
        ReplayDB db(t.path, t.key);  // No counter path needed.
        REQUIRE(db.get("peer") == 9);
    }
    // The binding is a line of the authenticated content.
    write_store_v1(t.path, t.key, 5, "#counter-bound:1\nrx=peer&snd=-&sid=-:9\n");
    REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key), ContainsSubstring("bound"));
    // Metadata this version does not understand is refused, not skipped,
    // also a flag without a value (Review RC-8: a line without ':' was
    // dropped before the metadata check saw it).
    for (const std::string meta : {"#counter-bound:2\n", "#future-flag:1\n", "#require-tpm\n",
                                   "#counter-bound\n", "#\n"}) {
        CAPTURE(meta);
        write_store_v1(t.path, t.key, 5, meta + "rx=peer&snd=-&sid=-:9\n");
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key), ContainsSubstring("unsupported metadata"));
    }
}

TEST_CASE("ReplayDB: scope keys cannot inject store lines", "[replay][security][regression]") {
    // Review RC-6: the store is one "key:counter" line per scope, and key
    // parts were written as given. A newline in any part injected lines: a
    // '#' line made every later open fail with "unsupported metadata", and
    // a counter line for another scope could reset that scope's counter.
    init_once();
    TempReplayDB t;
    ReplayDB&    db = *t.get();
    REQUIRE(db.advance_scoped("rx", std::string("snd"), std::nullopt, 3));
    const Bytes before = read_all(t.path);
    const std::vector<std::string> bad = {
        "s\n#x", "s\r", std::string("s\0x", 3), "x\nrx=rx&snd=snd&sid=-:0\nrx=z", "\n"};
    for (const std::string& b : bad) {
        CAPTURE(b);
        CHECK_THROWS_AS(db.advance_scoped("rx", std::string("snd"), b, 5), std::invalid_argument);
        CHECK_THROWS_AS(db.advance_scoped("rx", b, std::nullopt, 5), std::invalid_argument);
        CHECK_THROWS_AS(db.advance_scoped(b, std::nullopt, std::nullopt, 5), std::invalid_argument);
        CHECK_THROWS_AS(db.next_scoped(b, std::nullopt, std::nullopt), std::invalid_argument);
        CHECK_THROWS_AS(db.set_scoped("rx", b, std::nullopt, 5), std::invalid_argument);
        CHECK_THROWS_AS(db.set(b, 5), std::invalid_argument);
        CHECK_THROWS_AS(db.get_scoped("rx", std::nullopt, b), std::invalid_argument);
        CHECK_THROWS_AS(db.get(b), std::invalid_argument);
    }
    CHECK(read_all(t.path) == before);  // Nothing was written.
    t.db.reset();
    t.db.emplace(t.path, t.key);  // The store still opens, unchanged.
    REQUIRE(t.get()->get_scoped("rx", std::string("snd"), std::nullopt) == 3);
    REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::string("h:73"), 1));  // Hex is fine.
}

TEST_CASE("ReplayDB: CreateNew loses cleanly against an existing file",
          "[replay][security][regression]") {
    // CreateNew checked exists() and wrote the file later, so creators racing
    // on one path could all "succeed", each replacing the store before it.
    init_once();
    using Catch::Matchers::ContainsSubstring;

    SECTION("an existing store is left untouched") {
        TempReplayDB t;
        REQUIRE(t.get()->advance_scoped("rx", std::string("snd"), std::nullopt, 7));
        t.db.reset();
        const Bytes before = read_all(t.path);
        REQUIRE_THROWS_WITH(ReplayDB(t.path, t.key, std::nullopt, ReplayDbOpen::CreateNew),
                            ContainsSubstring("already exists"));
        REQUIRE(read_all(t.path) == before);
        REQUIRE(stray_temp_files(t.path).empty());
        REQUIRE(ReplayDB(t.path, t.key).get_scoped("rx", std::string("snd"), std::nullopt) == 7);
    }
    SECTION("of many racing creators exactly one wins") {
        constexpr int kCreators = 8;
        constexpr int kRounds   = 10;
        // Each creator has its own MAC key, so the store on disk shows who won.
        std::array<TempReplayDB, kCreators> creators;
        for (int round = 0; round < kRounds; ++round) {
            CAPTURE(round);
            TempReplayDB target;  // A fresh path, removed again on scope exit.
            target.db.reset();
            std::filesystem::remove(target.path);

            std::array<bool, kCreators>        won{};
            std::array<std::string, kCreators> errors;
            std::latch                         start{kCreators};
            {
                std::vector<std::jthread> threads;
                for (std::size_t i = 0; i < kCreators; ++i) {
                    threads.emplace_back([&, i] {
                        start.arrive_and_wait();
                        try {
                            const ReplayDB db(target.path, creators[i].key, std::nullopt,
                                              ReplayDbOpen::CreateNew);
                            won[i] = true;
                        } catch (const std::exception& e) {
                            errors[i] = e.what();
                        }
                    });
                }
            }
            REQUIRE(std::ranges::count(won, true) == 1);
            const auto winner = static_cast<std::size_t>(std::ranges::find(won, true) - won.begin());
            for (std::size_t i = 0; i < kCreators; ++i) {
                if (i == winner) continue;
                CAPTURE(i);
                CHECK_THAT(errors[i], ContainsSubstring("already exists"));
                CHECK_THROWS(ReplayDB(target.path, creators[i].key));  // Not this creator's store.
            }
            REQUIRE_NOTHROW(ReplayDB(target.path, creators[winner].key));
            REQUIRE(stray_temp_files(target.path).empty());
        }
    }
}

TEST_CASE("encrypt refuses what decrypt would reject: payload and AAD caps",
          "[packet][regression]") {
    // A plaintext just over 1 MiB used to encrypt "successfully" into a
    // packet whose ciphertext exceeded MAX_CIPHERTEXT_SIZE, so every decrypt
    // of it failed. serialize() now enforces the same caps as deserialize().
    init_once();
    auto rx = gen_x25519();
    constexpr std::size_t kMaxCt  = 1024 * 1024;
    constexpr std::size_t kMaxAad = 64 * 1024;
    constexpr std::size_t kTag    = crypto_aead_xchacha20poly1305_ietf_ABYTES;

    const Bytes largest(kMaxCt - kTag, 0x42);  // Ciphertext exactly at the cap.
    auto wire = encrypt_packet(rx.pk, largest, EncryptOptions{});
    REQUIRE(wire.has_value());
    auto back = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, anonymous());
    REQUIRE(back.has_value());
    REQUIRE(back->plaintext.bytes() == largest);

    const Bytes too_big(kMaxCt - kTag + 1, 0x42);
    auto refused = encrypt_packet(rx.pk, too_big, EncryptOptions{});
    REQUIRE_FALSE(refused.has_value());
    REQUIRE(refused.error().code == ErrorCode::PacketFieldOversized);

    auto big_aad = encrypt_packet(rx.pk, kPlain, EncryptOptions{.aad = Bytes(kMaxAad + 1, 0x01)});
    REQUIRE_FALSE(big_aad.has_value());
    REQUIRE(big_aad.error().code == ErrorCode::PacketFieldOversized);
}

TEST_CASE("encrypt/decrypt: no per-process operation budget", "[packet][regression]") {
    // NKX-AUD-016: a process-wide limiter inside encrypt/decrypt refused every
    // operation after the 10th per receiver key for the rest of the process,
    // and anyone who knew the receiver's public key could use up that budget.
    init_once();
    auto rx = gen_x25519();
    for (int i = 0; i < 200; ++i) {
        CAPTURE(i);
        auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{});
        REQUIRE(wire.has_value());
        auto ok = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, anonymous());
        REQUIRE(ok.has_value());
        REQUIRE(ok->plaintext.bytes() == kPlain);
    }
}

// ---------------------------------------------------------------------------
// Sender policy (NKX-AUD-006, NC-12): a pinned sender by default, anonymous
// senders only when allowed explicitly, and every signature and signer
// binding in a packet must agree under either policy.
// ---------------------------------------------------------------------------

namespace {

/// A signer on the PQC signing path. The Ed25519 scheme of that path needs
/// no liboqs, so the tests below run in every build.
struct PqcPathSigner {
    PqcSignerConfig   signer;
    PqcVerifierConfig verifier;
};

PqcPathSigner make_pqc_path_signer(pqc::SigType type) {
    auto kp = pqc::SignatureFactory{}.create(type)->generate_keypair();
    PqcVerifierConfig verifier{type, kp.public_key};
    return PqcPathSigner{PqcSignerConfig{type, std::move(kp.secret_key), std::move(kp.public_key)},
                         std::move(verifier)};
}

/// What a decrypt must do: fail with `error`, or succeed and report exactly
/// the pins named here as verified (neither: anonymous).
struct Outcome {
    std::optional<ErrorCode> error;
    bool                     ed25519 = false;
    bool                     pqc     = false;
};
Outcome rejected(ErrorCode code) { return Outcome{code}; }
const Outcome kAnonymous{};
const Outcome kEdPin{std::nullopt, true, false};
const Outcome kPqcPin{std::nullopt, false, true};
const Outcome kBothPins{std::nullopt, true, true};

/// Packets from Alice (Ed25519 and PQC-path keys) and Mallory, and the ways
/// their signatures and signer bindings can be broken, stripped, added or
/// rewritten.
class PolicyFixture {
  public:
    PolicyFixture()
        : pq_alice_{make_pqc_path_signer(pqc::SigType::CLASSIC_ED25519)},
          pq_mallory_{make_pqc_path_signer(pqc::SigType::CLASSIC_ED25519)} {
        const Bytes unsigned_wire = seal(EncryptOptions{.aad = kAad});
        const Bytes ed_alice      = seal(EncryptOptions{.aad = kAad, .signer = &alice_});
        const Bytes pq_alice      = seal(EncryptOptions{.aad = kAad, .pqc_signer = &pq_alice_.signer});
        const Bytes both_alice    = seal(EncryptOptions{.aad = kAad, .signer = &alice_, .pqc_signer = &pq_alice_.signer});
        const Bytes ed_mallory    = seal(EncryptOptions{.aad = kAad, .signer = &mallory_});
        const Bytes both_mallory  = seal(EncryptOptions{.aad = kAad, .signer = &mallory_, .pqc_signer = &pq_mallory_.signer});
        // Alice's PQC key with another Ed25519 key (Mallory's here; in
        // practice, say, a new Ed25519 key of Alice's that the receiver has
        // not pinned yet).
        const Bytes ed_mallory_pq_alice =
            seal(EncryptOptions{.aad = kAad, .signer = &mallory_, .pqc_signer = &pq_alice_.signer});

        add("unsigned", unsigned_wire);
        add("ed-alice", ed_alice);
        add("pq-alice", pq_alice);
        add("both-alice", both_alice);
        add("ed-mallory", ed_mallory);
        add("pq-mallory", seal(EncryptOptions{.aad = kAad, .pqc_signer = &pq_mallory_.signer}));
        add("both-mallory", both_mallory);
        add("ed-mallory-invalid", edit(ed_mallory, [](Packet& p) { (*p.signature)[0] ^= 0x01; }));
        // Mallory's packet with its PQC block damaged, stripped or added on
        // the way. Neither her Ed25519 signature nor the AEAD associated data
        // covers the signature blocks or their flags, so her Ed25519
        // signature still verifies: the packet was changed all the same.
        add("both-mallory-pq-invalid", edit(both_mallory, [](Packet& p) { p.pqc_sig[0] ^= 0x01; }));
        add("both-mallory-pq-stripped", edit(both_mallory, strip_pqc));
        add("ed-mallory-pq-added-unbound", edit(ed_mallory, [this](Packet& p) {
                REQUIRE(packet_io::attach_pqc_signature(p, pq_mallory_.signer, "").has_value());
            }));
        add("ed-mallory-pq-alice", ed_mallory_pq_alice);
        add("ed-mallory-pq-alice-invalid", edit(ed_mallory_pq_alice, [](Packet& p) { p.pqc_sig[0] ^= 0x01; }));
        // The signer binding rewritten on the way by someone who cannot sign
        // for the new key: Alice's packet bound to Mallory, and Mallory's
        // bound to Alice. No key signed either result.
        add("ed-rebound", edit(ed_alice, [this](Packet& p) { p.signer_ed25519_pk = mallory_.pk(); }));
        add("ed-mallory-rebound", edit(ed_mallory, [this](Packet& p) { p.signer_ed25519_pk = alice_.pk(); }));
        // Rewritten by Mallory, who then signs Alice's packet as her own:
        // Mallory did sign it, but the binding is in the AEAD associated
        // data, so the AEAD rejects it wherever the sender checks pass.
        add("ed-resigned", edit(ed_alice, [this](Packet& p) {
                p.signer_ed25519_pk = mallory_.pk();
                strip_ed(p);
                REQUIRE(packet_io::attach_classical_signature(p, mallory_, "").has_value());
            }));
        add("ed-invalid", edit(ed_alice, [](Packet& p) { (*p.signature)[0] ^= 0x01; }));
        add("pq-invalid", edit(pq_alice, [](Packet& p) { p.pqc_sig[0] ^= 0x01; }));
        add("both-ed-invalid", edit(both_alice, [](Packet& p) { (*p.signature)[0] ^= 0x01; }));
        // Stripped: the signature is deleted, its binding (inside the AEAD
        // associated data) stays.
        add("ed-stripped", edit(ed_alice, strip_ed));
        add("pq-stripped", edit(pq_alice, strip_pqc));
        add("both-ed-stripped", edit(both_alice, strip_ed));
        // Added: a valid signature by Alice on the anonymous packet, without
        // a binding. The AEAD still verifies: signature flags are outside it.
        add("ed-sig-unbound", edit(unsigned_wire, [this](Packet& p) {
                REQUIRE(packet_io::attach_classical_signature(p, alice_, "").has_value());
            }));
        add("pq-sig-unbound", edit(unsigned_wire, [this](Packet& p) {
                REQUIRE(packet_io::attach_pqc_signature(p, pq_alice_.signer, "").has_value());
            }));
        add("malformed", Bytes(unsigned_wire.begin(), unsigned_wire.begin() + 40));
    }

    [[nodiscard]] DecryptOptions policy(std::string_view name) const {
        if (name == "none") return DecryptOptions{};
        if (name == "ed-pin") return DecryptOptions{.expected_signer_ed25519_pk = alice_.pk()};
        if (name == "pq-pin") return DecryptOptions{.pqc_verifier = &pq_alice_.verifier};
        if (name == "both-pins") {
            return DecryptOptions{.expected_signer_ed25519_pk = alice_.pk(), .pqc_verifier = &pq_alice_.verifier};
        }
        REQUIRE(name == "anonymous");
        return anonymous();
    }

    [[nodiscard]] const Bytes& packet(const std::string& name) const {
        const auto it = std::ranges::find(packets_, name, &std::pair<std::string, Bytes>::first);
        REQUIRE(it != packets_.end());
        return it->second;
    }

    /// Decrypts @p packet under @p policy and checks the exact outcome.
    void check(std::string_view policy_name, const std::string& packet_name, const Outcome& want) const {
        CAPTURE(policy_name, packet_name);
        const auto r = decrypt_packet(rx_.pk, rx_.sk.bytes(), packet(packet_name), policy(policy_name));
        if (want.error) {
            REQUIRE_FALSE(r.has_value());
            CAPTURE(r.error().name(), r.error().message);
            REQUIRE(r.error().code == *want.error);
            if (*want.error == ErrorCode::UnexpectedSigner) {
                // Every such packet here is Mallory's, under Alice's pin.
                REQUIRE(r.error().message == signed_by_other(mallory_.pk(), alice_.pk()));
            }
            return;
        }
        if (!r) {
            CAPTURE(r.error().name(), r.error().message);
        }
        REQUIRE(r.has_value());
        REQUIRE(r->plaintext.bytes() == kPlain);
        REQUIRE(r->replay.status() == ReplayStatus::NotChecked);
        REQUIRE(r->sender.authenticated() == (want.ed25519 || want.pqc));
        REQUIRE(r->sender.ed25519_pk.has_value() == want.ed25519);
        if (want.ed25519) {
            REQUIRE(*r->sender.ed25519_pk == alice_.pk());
        }
        REQUIRE(r->sender.pqc.has_value() == want.pqc);
        if (want.pqc) {
            REQUIRE(r->sender.pqc->type == pqc::SigType::CLASSIC_ED25519);
            REQUIRE(r->sender.pqc->key_id ==
                    pqc_signer_id(pqc::SigType::CLASSIC_ED25519, pq_alice_.verifier.public_key));
        }
    }

    [[nodiscard]] const std::vector<std::pair<std::string, Bytes>>& packets() const { return packets_; }

  private:
    static void strip_ed(Packet& p) {
        p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
        p.signature.reset();
    }
    static void strip_pqc(Packet& p) {
        p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_PQC_SIG);
        p.pqc_sig.clear();
        p.pqc_sig_type = 0;
    }

    Bytes seal(const EncryptOptions& o) const {
        auto wire = encrypt_packet(rx_.pk, kPlain, o);
        REQUIRE(wire.has_value());
        return std::move(*wire);
    }
    static Bytes edit(const Bytes& wire, const std::function<void(Packet&)>& change) {
        Packet p = parse(wire);
        change(p);
        return reserialize(p);
    }
    void add(std::string name, Bytes wire) { packets_.emplace_back(std::move(name), std::move(wire)); }

    X25519KeyPair                              rx_ = gen_x25519();
    MemSigner                                  alice_;
    MemSigner                                  mallory_;
    PqcPathSigner                              pq_alice_;
    PqcPathSigner                              pq_mallory_;
    std::vector<std::pair<std::string, Bytes>> packets_;
};

}  // namespace

TEST_CASE("sender policy: the outcome of every policy for every kind of packet",
          "[packet][security][sender-policy]") {
    init_once();
    const PolicyFixture fx;
    using enum ErrorCode;

    // No pin and no explicit anonymous policy: a configuration error,
    // reported before the packet is parsed, so even malformed bytes get it.
    for (const auto& entry : fx.packets()) {
        fx.check("none", entry.first, rejected(SenderPolicyInvalid));
    }

    fx.check("ed-pin", "unsigned",         rejected(SignatureMissing));
    fx.check("ed-pin", "ed-alice",         kEdPin);
    fx.check("ed-pin", "pq-alice",         rejected(SignatureMissing));
    fx.check("ed-pin", "both-alice",       rejected(SignatureUnverifiable));
    // A valid signature by the key the packet is bound to, which is not the
    // pin: another key signed the packet, and the error names both keys.
    // Corrupted or rebound on the way, no key signed it: an invalid
    // signature, as before. Mallory, who re-signed Alice's packet, did.
    fx.check("ed-pin", "ed-mallory",       rejected(UnexpectedSigner));
    fx.check("ed-pin", "pq-mallory",       rejected(SignatureMissing));
    // A PQC signature in the packet must check out too, and without a PQC
    // pin it cannot: the packet carries only the PQC key id, so Mallory's
    // PQC signature cannot be told from a damaged one. Damaged, stripped or
    // added on the way, the PQC block changed outside what the Ed25519
    // signature covers. Each stays an invalid signature, as before.
    fx.check("ed-pin", "both-mallory",     rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "both-mallory-pq-invalid", rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "both-mallory-pq-stripped", rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "ed-mallory-pq-added-unbound", rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "ed-mallory-pq-alice", rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "ed-mallory-pq-alice-invalid", rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "ed-mallory-invalid", rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "ed-rebound",       rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "ed-mallory-rebound", rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "ed-resigned",      rejected(UnexpectedSigner));
    fx.check("ed-pin", "ed-invalid",       rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "pq-invalid",       rejected(SignatureMissing));
    fx.check("ed-pin", "both-ed-invalid",  rejected(SignatureVerifyFailed));
    fx.check("ed-pin", "ed-stripped",      rejected(SignatureMissing));
    fx.check("ed-pin", "pq-stripped",      rejected(SignatureMissing));
    fx.check("ed-pin", "both-ed-stripped", rejected(SignatureMissing));
    fx.check("ed-pin", "ed-sig-unbound",   rejected(SignerBindingMismatch));
    fx.check("ed-pin", "pq-sig-unbound",   rejected(SignatureMissing));
    fx.check("ed-pin", "malformed",        rejected(PacketTruncated));

    fx.check("pq-pin", "unsigned",         rejected(SignatureMissing));
    fx.check("pq-pin", "ed-alice",         rejected(SignatureMissing));
    fx.check("pq-pin", "pq-alice",         kPqcPin);
    // The Ed25519 signature verifies against the key bound in the packet;
    // that key is nobody the receiver pinned, so it is not reported.
    fx.check("pq-pin", "both-alice",       kPqcPin);
    fx.check("pq-pin", "ed-mallory",       rejected(SignatureMissing));
    // A PQC pin names no other signer: the packet carries only the PQC key
    // id, so Mallory's valid PQC signature cannot be told from a forged one.
    fx.check("pq-pin", "pq-mallory",       rejected(SignatureVerifyFailed));
    fx.check("pq-pin", "both-mallory",     rejected(SignatureVerifyFailed));
    fx.check("pq-pin", "both-mallory-pq-invalid", rejected(SignatureVerifyFailed));
    fx.check("pq-pin", "both-mallory-pq-stripped", rejected(SignatureMissing));
    fx.check("pq-pin", "ed-mallory-pq-added-unbound", rejected(SignatureVerifyFailed));
    // Alice's PQC signature verifies under the pin, and the Ed25519 one
    // under the key bound in the packet, which is not reported.
    fx.check("pq-pin", "ed-mallory-pq-alice", kPqcPin);
    fx.check("pq-pin", "ed-mallory-pq-alice-invalid", rejected(SignatureVerifyFailed));
    fx.check("pq-pin", "ed-mallory-invalid", rejected(SignatureMissing));
    fx.check("pq-pin", "ed-rebound",       rejected(SignatureMissing));
    fx.check("pq-pin", "ed-mallory-rebound", rejected(SignatureMissing));
    fx.check("pq-pin", "ed-resigned",      rejected(SignatureMissing));
    fx.check("pq-pin", "ed-invalid",       rejected(SignatureMissing));
    fx.check("pq-pin", "pq-invalid",       rejected(SignatureVerifyFailed));
    fx.check("pq-pin", "both-ed-invalid",  rejected(SignatureVerifyFailed));
    fx.check("pq-pin", "ed-stripped",      rejected(SignatureMissing));
    fx.check("pq-pin", "pq-stripped",      rejected(SignatureMissing));
    fx.check("pq-pin", "both-ed-stripped", rejected(SignatureMissing));
    fx.check("pq-pin", "ed-sig-unbound",   rejected(SignatureMissing));
    fx.check("pq-pin", "pq-sig-unbound",   rejected(SignerBindingMismatch));
    fx.check("pq-pin", "malformed",        rejected(PacketTruncated));

    fx.check("both-pins", "unsigned",         rejected(SignatureMissing));
    fx.check("both-pins", "ed-alice",         rejected(SignatureMissing));
    fx.check("both-pins", "pq-alice",         rejected(SignatureMissing));
    fx.check("both-pins", "both-alice",       kBothPins);
    fx.check("both-pins", "ed-mallory",       rejected(UnexpectedSigner));
    fx.check("both-pins", "pq-mallory",       rejected(SignatureMissing));
    // Mallory's PQC signature does not verify under Alice's PQC pin, and
    // cannot be told from a damaged one: an invalid signature. Alice's PQC
    // signature next to Mallory's Ed25519 one does verify, so that packet
    // checks out and names Mallory's Ed25519 key, unless it was damaged.
    fx.check("both-pins", "both-mallory",     rejected(SignatureVerifyFailed));
    fx.check("both-pins", "both-mallory-pq-invalid", rejected(SignatureVerifyFailed));
    fx.check("both-pins", "both-mallory-pq-stripped", rejected(SignatureVerifyFailed));
    fx.check("both-pins", "ed-mallory-pq-added-unbound", rejected(SignatureVerifyFailed));
    fx.check("both-pins", "ed-mallory-pq-alice", rejected(UnexpectedSigner));
    fx.check("both-pins", "ed-mallory-pq-alice-invalid", rejected(SignatureVerifyFailed));
    fx.check("both-pins", "ed-mallory-invalid", rejected(SignatureVerifyFailed));
    fx.check("both-pins", "ed-rebound",       rejected(SignatureVerifyFailed));
    fx.check("both-pins", "ed-mallory-rebound", rejected(SignatureVerifyFailed));
    fx.check("both-pins", "ed-resigned",      rejected(UnexpectedSigner));
    fx.check("both-pins", "ed-invalid",       rejected(SignatureVerifyFailed));
    fx.check("both-pins", "pq-invalid",       rejected(SignatureMissing));
    fx.check("both-pins", "both-ed-invalid",  rejected(SignatureVerifyFailed));
    fx.check("both-pins", "ed-stripped",      rejected(SignatureMissing));
    fx.check("both-pins", "pq-stripped",      rejected(SignatureMissing));
    fx.check("both-pins", "both-ed-stripped", rejected(SignatureMissing));
    fx.check("both-pins", "ed-sig-unbound",   rejected(SignatureMissing));
    fx.check("both-pins", "pq-sig-unbound",   rejected(SignatureMissing));
    fx.check("both-pins", "malformed",        rejected(PacketTruncated));

    // Anonymous senders allowed: the only claim is "anonymous", and a
    // signature that does not verify, cannot be verified, was stripped or
    // was added without a binding is still rejected.
    fx.check("anonymous", "unsigned",         kAnonymous);
    fx.check("anonymous", "ed-alice",         kAnonymous);
    fx.check("anonymous", "pq-alice",         rejected(SignatureUnverifiable));
    fx.check("anonymous", "both-alice",       rejected(SignatureUnverifiable));
    fx.check("anonymous", "ed-mallory",       kAnonymous);
    fx.check("anonymous", "pq-mallory",       rejected(SignatureUnverifiable));
    fx.check("anonymous", "both-mallory",     rejected(SignatureUnverifiable));
    fx.check("anonymous", "both-mallory-pq-invalid", rejected(SignatureUnverifiable));
    fx.check("anonymous", "both-mallory-pq-stripped", rejected(SignatureMissing));
    fx.check("anonymous", "ed-mallory-pq-added-unbound", rejected(SignerBindingMismatch));
    fx.check("anonymous", "ed-mallory-pq-alice", rejected(SignatureUnverifiable));
    fx.check("anonymous", "ed-mallory-pq-alice-invalid", rejected(SignatureUnverifiable));
    fx.check("anonymous", "ed-mallory-invalid", rejected(SignatureVerifyFailed));
    fx.check("anonymous", "ed-rebound",       rejected(SignatureVerifyFailed));
    fx.check("anonymous", "ed-mallory-rebound", rejected(SignatureVerifyFailed));
    // Mallory's signature verifies under the key bound in the packet, but
    // that binding is not the one the AEAD was sealed with.
    fx.check("anonymous", "ed-resigned",      rejected(AeadAuthFailed));
    fx.check("anonymous", "ed-invalid",       rejected(SignatureVerifyFailed));
    fx.check("anonymous", "pq-invalid",       rejected(SignatureUnverifiable));
    fx.check("anonymous", "both-ed-invalid",  rejected(SignatureVerifyFailed));
    fx.check("anonymous", "ed-stripped",      rejected(SignatureMissing));
    fx.check("anonymous", "pq-stripped",      rejected(SignatureMissing));
    fx.check("anonymous", "both-ed-stripped", rejected(SignatureMissing));
    fx.check("anonymous", "ed-sig-unbound",   rejected(SignerBindingMismatch));
    fx.check("anonymous", "pq-sig-unbound",   rejected(SignerBindingMismatch));
    fx.check("anonymous", "malformed",        rejected(PacketTruncated));
}

TEST_CASE("sender policy: only an intact packet signed by another key names that key",
          "[packet][security][sender-policy]") {
    // A receiver that pins Alice gets a packet with Mallory's Ed25519
    // signature. Intact, it names both keys when every signature in it
    // checks out: Mallory's under the key the packet is bound to and, when
    // the packet carries a PQC signature too, that one under the receiver's
    // PQC pin. A PQC signature the receiver cannot verify (no PQC pin, or by
    // another PQC key than the pin: only the key id travels) leaves it an
    // invalid signature. With any one bit flipped, the packet was changed on
    // the way: if it still parses, it fails the signature check
    // (SignatureVerifyFailed), otherwise with the parser's error. It is
    // never reported as signed by another key. The PQC block is outside
    // what the Ed25519 signature and the AEAD associated data cover, so a
    // flip there is caught only if the PQC signature is checked as well.
    init_once();
    auto                rx         = gen_x25519();
    MemSigner           alice;
    MemSigner           mallory;
    const PqcPathSigner pq_alice   = make_pqc_path_signer(pqc::SigType::CLASSIC_ED25519);
    const PqcPathSigner pq_mallory = make_pqc_path_signer(pqc::SigType::CLASSIC_ED25519);
    const DecryptOptions ed_pin{.expected_signer_ed25519_pk = alice.pk()};
    const DecryptOptions both_pins{.expected_signer_ed25519_pk = alice.pk(), .pqc_verifier = &pq_alice.verifier};

    struct Case {
        const char*            name;
        const PqcSignerConfig* pqc_signer;  // the PQC signature next to Mallory's Ed25519 one, if any
        const DecryptOptions*  policy;
        bool                   named;       // whether the intact packet names Mallory's key
    };
    const Case cases[] = {
        {"Ed25519 only, Ed25519 pin", nullptr, &ed_pin, true},
        {"Ed25519 only, both pins", nullptr, &both_pins, true},
        {"and Mallory's PQC signature, Ed25519 pin", &pq_mallory.signer, &ed_pin, false},
        {"and Mallory's PQC signature, both pins", &pq_mallory.signer, &both_pins, false},
        {"and Alice's PQC signature, both pins", &pq_alice.signer, &both_pins, true},
    };
    for (const Case& c : cases) {
        CAPTURE(c.name);
        const auto wire = encrypt_packet(rx.pk, kPlain,
                                         EncryptOptions{.aad = kAad, .signer = &mallory, .pqc_signer = c.pqc_signer});
        REQUIRE(wire.has_value());

        const auto intact = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, *c.policy);
        REQUIRE_FALSE(intact.has_value());
        CAPTURE(intact.error().name(), intact.error().message);
        if (c.named) {
            REQUIRE(intact.error().code == ErrorCode::UnexpectedSigner);
            REQUIRE(intact.error().message == signed_by_other(mallory.pk(), alice.pk()));
        } else {
            REQUIRE(intact.error().code == ErrorCode::SignatureVerifyFailed);
        }

        for (std::size_t i = 0; i < wire->size(); ++i) {
            for (int bit = 0; bit < 8; ++bit) {
                Bytes t = *wire;
                t[i] ^= static_cast<std::uint8_t>(1u << bit);
                CAPTURE(i, bit);
                const auto r = decrypt_packet(rx.pk, rx.sk.bytes(), t, *c.policy);
                REQUIRE_FALSE(r.has_value());
                CAPTURE(r.error().name(), r.error().message);
                const auto parsed = deserialize(t);
                REQUIRE(r.error().code == (parsed ? ErrorCode::SignatureVerifyFailed : parsed.error().code));
                REQUIRE(r.error().code != ErrorCode::UnexpectedSigner);
            }
        }
    }
}

TEST_CASE("sender policy: unusable options are refused before the packet is parsed",
          "[packet][security][sender-policy]") {
    init_once();
    auto         rx = gen_x25519();
    MemSigner    alice;
    const auto   pq = make_pqc_path_signer(pqc::SigType::CLASSIC_ED25519);
    TempReplayDB rx_db;
    const Bytes  garbage{0x00};  // Not a packet at all.
    const std::vector<std::uint8_t> no_key;

    const auto expect = [&](const DecryptOptions& o, ErrorCode code) {
        auto x = decrypt_packet(rx.pk, rx.sk.bytes(), garbage, o);
        REQUIRE_FALSE(x.has_value());
        REQUIRE(x.error().code == code);
        auto k = decrypt_packet_kem(no_key, no_key, garbage, o);
        REQUIRE_FALSE(k.has_value());
        REQUIRE(k.error().code == code);
    };
    expect(DecryptOptions{}, ErrorCode::SenderPolicyInvalid);
    expect(DecryptOptions{.session_id = "s", .pqc_verifier = nullptr}, ErrorCode::SenderPolicyInvalid);
    expect(DecryptOptions{.sender_policy = SenderPolicy::AllowAnonymous, .expected_signer_ed25519_pk = alice.pk()},
           ErrorCode::SenderPolicyInvalid);
    expect(DecryptOptions{.sender_policy = SenderPolicy::AllowAnonymous, .pqc_verifier = &pq.verifier},
           ErrorCode::SenderPolicyInvalid);
    expect(DecryptOptions{.sender_policy = static_cast<SenderPolicy>(7), .expected_signer_ed25519_pk = alice.pk()},
           ErrorCode::SenderPolicyInvalid);
    expect(DecryptOptions{.sender_policy = SenderPolicy::AllowAnonymous, .replay_db = rx_db.get()},
           ErrorCode::ReplaySenderUnauthenticated);
    // A usable policy reaches the parser.
    expect(anonymous(), ErrorCode::PacketTruncated);
}

TEST_CASE("sender policy: a packet that fails authentication never consumes the replay counter",
          "[packet][replay][security][sender-policy]") {
    init_once();
    auto         rx = gen_x25519();
    MemSigner    alice;
    const auto   pq = make_pqc_path_signer(pqc::SigType::CLASSIC_ED25519);
    TempReplayDB tx_db, rx_db;
    const DecryptOptions dec{.expected_signer_ed25519_pk = alice.pk(), .replay_db = rx_db.get()};

    auto g1 = encrypt_packet(rx.pk, Bytes{1}, EncryptOptions{.signer = &alice, .replay_db = tx_db.get()});
    auto g2 = encrypt_packet(rx.pk, Bytes{2}, EncryptOptions{.signer = &alice, .replay_db = tx_db.get(),
                                                             .pqc_signer = &pq.signer});
    auto g3 = encrypt_packet(rx.pk, Bytes{3}, EncryptOptions{.signer = &alice, .replay_db = tx_db.get()});
    REQUIRE((g1 && g2 && g3));
    REQUIRE(parse(*g3).counter == 3);

    // Counter 3, each failing the sender check in another way.
    Packet stripped = parse(*g3);
    stripped.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
    stripped.signature.reset();
    Packet invalid = parse(*g3);
    (*invalid.signature)[5] ^= 0x01;
    Packet added = parse(*g3);
    REQUIRE(packet_io::attach_pqc_signature(added, pq.signer, "").has_value());
    // And a packet that Mallory signed, in her own counter scope.
    MemSigner mallory;
    auto m1 = encrypt_packet(rx.pk, Bytes{9}, EncryptOptions{.signer = &mallory});
    REQUIRE(m1.has_value());
    const std::pair<Bytes, ErrorCode> failing[] = {
        {reserialize(stripped), ErrorCode::SignatureMissing},
        {reserialize(invalid), ErrorCode::SignatureVerifyFailed},
        {reserialize(added), ErrorCode::SignerBindingMismatch},
        {*g2, ErrorCode::SignatureUnverifiable},  // counter 2, PQC signature unpinned
        {*m1, ErrorCode::UnexpectedSigner},       // a valid signature, by another key
    };
    for (const auto& [wire, code] : failing) {
        auto r = decrypt_packet(rx.pk, rx.sk.bytes(), wire, dec);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == code);
    }
    // Mallory's counter was not consumed either: under her own pin her
    // packet is accepted, once.
    const DecryptOptions as_mallory{.expected_signer_ed25519_pk = mallory.pk(), .replay_db = rx_db.get()};
    auto theirs = decrypt_packet(rx.pk, rx.sk.bytes(), *m1, as_mallory);
    REQUIRE(plaintext_of(theirs) == Bytes{9});
    REQUIRE(theirs->replay.status() == ReplayStatus::Recorded);
    auto twice = decrypt_packet(rx.pk, rx.sk.bytes(), *m1, as_mallory);
    REQUIRE_FALSE(twice.has_value());
    REQUIRE(twice.error().code == ErrorCode::ReplayDetected);

    // Nothing moved: counter 1 is still accepted, which consumes it.
    auto first = decrypt_packet(rx.pk, rx.sk.bytes(), *g1, dec);
    REQUIRE(plaintext_of(first) == Bytes{1});
    REQUIRE(first->replay.status() == ReplayStatus::Recorded);
    REQUIRE(first->sender.ed25519_pk == alice.pk());
    auto again = decrypt_packet(rx.pk, rx.sk.bytes(), *g1, dec);
    REQUIRE_FALSE(again.has_value());
    REQUIRE(again.error().code == ErrorCode::ReplayDetected);
    REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *g3, dec)) == Bytes{3});
}

TEST_CASE("sender policy: with ReplayCommit::Deferred only commit() consumes the counter",
          "[packet][replay][security][sender-policy]") {
    init_once();
    auto         rx = gen_x25519();
    MemSigner    alice;
    TempReplayDB tx_db, rx_db;
    const DecryptOptions deferred{.expected_signer_ed25519_pk = alice.pk(), .replay_db = rx_db.get(),
                                  .replay_commit = ReplayCommit::Deferred};
    const DecryptOptions immediate{.expected_signer_ed25519_pk = alice.pk(), .replay_db = rx_db.get()};

    auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.signer = &alice, .replay_db = tx_db.get()});
    REQUIRE(wire.has_value());

    // Checked, not recorded: a result dropped without a commit (its
    // plaintext could not be stored) leaves the packet acceptable.
    {
        auto pending = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, deferred);
        REQUIRE(plaintext_of(pending) == kPlain);
        REQUIRE(pending->replay.status() == ReplayStatus::Pending);
    }
    // Two decrypts of one packet may both be pending; only the first commit
    // succeeds, and the second leaves its result pending (not accepted).
    auto r1 = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, deferred);
    auto r2 = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, deferred);
    REQUIRE((r1 && r2));
    REQUIRE(r1->replay.commit().has_value());
    REQUIRE(r1->replay.status() == ReplayStatus::Recorded);
    REQUIRE(r1->replay.commit().has_value());  // Recorded: a no-op.
    auto lost = r2->replay.commit();
    REQUIRE_FALSE(lost.has_value());
    REQUIRE(lost.error().code == ErrorCode::ReplayDetected);
    REQUIRE(r2->replay.status() == ReplayStatus::Pending);

    // Once recorded, the packet is a replay in either mode.
    for (const DecryptOptions* o : {&deferred, &immediate}) {
        auto r = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, *o);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::ReplayDetected);
    }

    // A moved-from state is NotChecked and records nothing.
    auto next = encrypt_packet(rx.pk, kPlain, EncryptOptions{.signer = &alice, .replay_db = tx_db.get()});
    REQUIRE(next.has_value());
    auto r3 = decrypt_packet(rx.pk, rx.sk.bytes(), *next, deferred);
    REQUIRE(r3.has_value());
    ReplayState taken = std::move(r3->replay);
    REQUIRE(r3->replay.status() == ReplayStatus::NotChecked);
    REQUIRE(r3->replay.commit().has_value());
    REQUIRE(taken.status() == ReplayStatus::Pending);
    REQUIRE(taken.commit().has_value());
    auto replayed = decrypt_packet(rx.pk, rx.sk.bytes(), *next, immediate);
    REQUIRE_FALSE(replayed.has_value());
    REQUIRE(replayed.error().code == ErrorCode::ReplayDetected);

    // Without a replay DB nothing is checked, whatever the commit mode.
    auto none = decrypt_packet(rx.pk, rx.sk.bytes(), *wire,
        DecryptOptions{.expected_signer_ed25519_pk = alice.pk(), .replay_commit = ReplayCommit::Deferred});
    REQUIRE(none.has_value());
    REQUIRE(none->replay.status() == ReplayStatus::NotChecked);
}

#ifdef NOCTURNE_ENABLE_PQC
TEST_CASE("packet v4: hybrid KEM packet header tampering is detected", "[packet][security][pqc][e2e]") {
    init_once();
    auto kem = pqc::KEMFactory{}.create(pqc::KEMType::HYBRID_X25519_MLKEM1024);
    auto kp = kem->generate_keypair();
    const auto& pk = kp.public_key;
    const auto& sk = kp.secret_key;

    auto wire = encrypt_packet_kem(pqc::KEMType::HYBRID_X25519_MLKEM1024, pk, kPlain,
                                   EncryptOptions{.aad = kAad, .rotation_id = 3});
    REQUIRE(wire.has_value());
    auto ok = decrypt_packet_kem(pk, sk, *wire, anonymous());
    REQUIRE(ok.has_value());
    REQUIRE(ok->plaintext.bytes() == kPlain);

    for (const auto& [name, mutate] : header_mutations()) {
        CAPTURE(name);
        Packet p = parse(*wire);
        mutate(p);
        auto r = decrypt_packet_kem(pk, sk, reserialize(p), anonymous());
        REQUIRE_FALSE(r.has_value());
    }
    // KEM ciphertext tampering.
    Packet p = parse(*wire);
    p.pqc_kem_ct[10] ^= 1;
    REQUIRE_FALSE(decrypt_packet_kem(pk, sk, reserialize(p), anonymous()).has_value());
}

TEST_CASE("packet v4: a hybrid KEM ciphertext of the retired version is rejected",
          "[packet][security][pqc][regression]") {
    // NKX-AUD-008: the hybrid KEM ciphertext version went from 4 (combiner
    // that hashed neither ct_X nor pk_X) to 5. A packet whose KEM ciphertext
    // still says 4 must fail decapsulation with a clear error.
    init_once();
    auto kem = pqc::KEMFactory{}.create(pqc::KEMType::HYBRID_X25519_MLKEM1024);
    auto kp = kem->generate_keypair();

    auto wire = encrypt_packet_kem(pqc::KEMType::HYBRID_X25519_MLKEM1024, kp.public_key, kPlain,
                                   EncryptOptions{});
    REQUIRE(wire.has_value());
    auto ok = decrypt_packet_kem(kp.public_key, kp.secret_key, *wire, anonymous());
    REQUIRE(ok.has_value());
    REQUIRE(ok->plaintext.bytes() == kPlain);

    Packet p = parse(*wire);
    CHECK(p.pqc_kem_ct[0] == 5);
    p.pqc_kem_ct[0] = 4;
    auto r = decrypt_packet_kem(kp.public_key, kp.secret_key, reserialize(p), anonymous());
    REQUIRE_FALSE(r.has_value());
    REQUIRE(r.error().code == ErrorCode::KemDecapsulateFailed);
    REQUIRE_THAT(r.error().message,
                 Catch::Matchers::ContainsSubstring("Unsupported hybrid KEM ciphertext version 4"));
}

TEST_CASE("packet v4: KEM path replay requires sender authentication and commits after auth", "[packet][replay][pqc]") {
    init_once();
    auto kem = pqc::KEMFactory{}.create(pqc::KEMType::HYBRID_X25519_MLKEM1024);
    auto kp = kem->generate_keypair();
    MemSigner signer;
    TempReplayDB tx_db, rx_db;

    auto wire = encrypt_packet_kem(pqc::KEMType::HYBRID_X25519_MLKEM1024, kp.public_key, kPlain,
                                   EncryptOptions{.signer = &signer, .replay_db = tx_db.get()});
    REQUIRE(wire.has_value());

    auto unpinned = decrypt_packet_kem(kp.public_key, kp.secret_key, *wire,
                                       DecryptOptions{.replay_db = rx_db.get()});
    REQUIRE_FALSE(unpinned.has_value());
    REQUIRE(unpinned.error().code == ErrorCode::SenderPolicyInvalid);
    auto unauth = decrypt_packet_kem(kp.public_key, kp.secret_key, *wire,
        DecryptOptions{.sender_policy = SenderPolicy::AllowAnonymous, .replay_db = rx_db.get()});
    REQUIRE_FALSE(unauth.has_value());
    REQUIRE(unauth.error().code == ErrorCode::ReplaySenderUnauthenticated);

    const DecryptOptions dec{.expected_signer_ed25519_pk = signer.pk(), .replay_db = rx_db.get()};
    // Corrupted-but-signed packet with a huge counter must not burn the counter.
    Packet p = parse(*wire);
    p.counter = UINT64_MAX;
    p.ciphertext[0] ^= 1;
    p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
    p.signature.reset();
    REQUIRE(packet_io::attach_classical_signature(p, signer, "").has_value());
    REQUIRE_FALSE(decrypt_packet_kem(kp.public_key, kp.secret_key, reserialize(p), dec).has_value());

    REQUIRE(decrypt_packet_kem(kp.public_key, kp.secret_key, *wire, dec).has_value());
    auto replay = decrypt_packet_kem(kp.public_key, kp.secret_key, *wire, dec);
    REQUIRE_FALSE(replay.has_value());
    REQUIRE(replay.error().code == ErrorCode::ReplayDetected);
}

TEST_CASE("packet v4: KEM path sender counters never repeat and strictly increase",
          "[packet][replay][pqc][regression]") {
    // Same sender-counter fixes as the X25519 path: an atomic take-next with
    // a replay DB, the clock counter without one.
    init_once();
    auto kem = pqc::KEMFactory{}.create(pqc::KEMType::HYBRID_X25519_MLKEM1024);
    auto kp  = kem->generate_keypair();
    constexpr int kRounds    = 12;
    constexpr int kSenders   = 8;
    constexpr int kPerSender = 4;

    SECTION("sharing a replay DB: every counter from 1 to N exactly once") {
        TempReplayDB tx_db;
        const auto all = counters_from_concurrent_senders(kRounds, kSenders, kPerSender, [&] {
            return encrypt_packet_kem(pqc::KEMType::HYBRID_X25519_MLKEM1024, kp.public_key, kPlain,
                                      EncryptOptions{.replay_db = tx_db.get()});
        });
        REQUIRE(all == one_to(kRounds * kSenders * kPerSender));
    }
    SECTION("without a replay DB: increasing, and accepted by a tracking receiver") {
        MemSigner signer;
        TempReplayDB rx_db;
        const DecryptOptions dec{.expected_signer_ed25519_pk = signer.pk(), .replay_db = rx_db.get()};
        std::vector<std::uint64_t> counters;
        for (int i = 0; i < 16; ++i) {
            CAPTURE(i);
            auto wire = encrypt_packet_kem(pqc::KEMType::HYBRID_X25519_MLKEM1024, kp.public_key, kPlain,
                                           EncryptOptions{.signer = &signer});
            REQUIRE(wire.has_value());
            counters.push_back(parse(*wire).counter);
            REQUIRE(decrypt_packet_kem(kp.public_key, kp.secret_key, *wire, dec).has_value());
        }
        REQUIRE(strictly_increasing(counters));
    }
}

namespace {
struct PqcIdentity {
    pqc::SigType      type;
    pqc::SigKeyPair   kp;
    PqcSignerConfig   signer;
    PqcVerifierConfig verifier;
    explicit PqcIdentity(pqc::SigType t)
        : type{t},
          kp{pqc::SignatureFactory{}.create(t)->generate_keypair()},
          signer{t, Bytes(kp.secret_key), kp.public_key},
          verifier{t, kp.public_key} {}
};
}  // namespace

TEST_CASE("signer binding: PQC signer id known-answer encoding", "[packet][binding]") {
    // Pins the exact wire derivation; a change here breaks interoperability.
    init_once();
    const Bytes pk = {0x00, 0x01, 0x02, 0xFE, 0xFF};
    const char label[] = "nocturne-pqc-signer-id-v1";
    Bytes msg(label, label + sizeof(label) - 1);
    msg.push_back(static_cast<std::uint8_t>(pqc::SigType::PURE_MLDSA87));
    for (std::uint8_t b : {std::uint8_t{5}, std::uint8_t{0}, std::uint8_t{0}, std::uint8_t{0}}) {
        msg.push_back(b);
    }
    msg.insert(msg.end(), pk.begin(), pk.end());
    std::array<std::uint8_t, 32> expected{};
    REQUIRE(crypto_generichash(expected.data(), expected.size(), msg.data(), msg.size(), nullptr, 0) == 0);
    REQUIRE(pqc_signer_id(pqc::SigType::PURE_MLDSA87, pk) == expected);
}

TEST_CASE("signer binding: PQC signer id", "[packet][binding][pqc]") {
    init_once();
    PqcIdentity a{pqc::SigType::PURE_MLDSA87};
    PqcIdentity b{pqc::SigType::PURE_MLDSA87};
    const auto id_a = pqc_signer_id(a.type, a.kp.public_key);
    REQUIRE(id_a == pqc_signer_id(a.type, a.kp.public_key));
    REQUIRE(id_a != pqc_signer_id(b.type, b.kp.public_key));
    REQUIRE(id_a != pqc_signer_id(pqc::SigType::HYBRID_ED25519_MLDSA87, a.kp.public_key));
    Bytes trimmed(a.kp.public_key.begin(), a.kp.public_key.end() - 1);
    REQUIRE(id_a != pqc_signer_id(a.type, trimmed));

    auto rx = gen_x25519();
    auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.pqc_signer = &a.signer});
    REQUIRE(wire.has_value());
    const Packet p = parse(*wire);
    REQUIRE(p.flags == (FLAG_HAS_SIGNER_PQC | FLAG_HAS_PQC_SIG));
    REQUIRE(p.signer_pqc_id == id_a);
}

TEST_CASE("signer binding: PQC re-sign by another trusted PQC signer is rejected", "[packet][replay][security][binding][pqc]") {
    init_once();
    auto rx = gen_x25519();
    PqcIdentity alice{pqc::SigType::PURE_MLDSA87};
    PqcIdentity mallory{pqc::SigType::PURE_MLDSA87};
    TempReplayDB alice_tx, mallory_tx, rx_db;
    auto pin = [&](PqcIdentity& id) { return DecryptOptions{.replay_db = rx_db.get(), .pqc_verifier = &id.verifier}; };

    auto a1 = encrypt_packet(rx.pk, Bytes{1}, EncryptOptions{.replay_db = alice_tx.get(), .pqc_signer = &alice.signer});
    REQUIRE(a1.has_value());
    REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *a1, pin(alice))) == Bytes{1});

    for (bool rewrite : {false, true}) {
        CAPTURE(rewrite);
        Packet p = parse(*a1);
        p.counter = UINT64_MAX;
        if (rewrite) {
            p.signer_pqc_id = pqc_signer_id(mallory.type, mallory.kp.public_key);
        }
        p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_PQC_SIG);
        p.pqc_sig.clear();
        p.pqc_sig_type = 0;
        REQUIRE(packet_io::attach_pqc_signature(p, mallory.signer, "").has_value());
        auto r = decrypt_packet(rx.pk, rx.sk.bytes(), reserialize(p), pin(mallory));
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == (rewrite ? ErrorCode::AeadAuthFailed : ErrorCode::SignerBindingMismatch));
    }
    // Independent counters; nothing burned.
    auto m1 = encrypt_packet(rx.pk, Bytes{9}, EncryptOptions{.replay_db = mallory_tx.get(), .pqc_signer = &mallory.signer});
    REQUIRE(m1.has_value());
    REQUIRE(plaintext_of(decrypt_packet(rx.pk, rx.sk.bytes(), *m1, pin(mallory))) == Bytes{9});
    auto replay = decrypt_packet(rx.pk, rx.sk.bytes(), *a1, pin(alice));
    REQUIRE_FALSE(replay.has_value());
    REQUIRE(replay.error().code == ErrorCode::ReplayDetected);
}

TEST_CASE("signer binding: encrypt validates the PQC signer public key", "[packet][binding][pqc]") {
    init_once();
    auto rx = gen_x25519();
    PqcIdentity a{pqc::SigType::PURE_MLDSA87};
    PqcIdentity b{pqc::SigType::PURE_MLDSA87};

    PqcSignerConfig missing{a.type, Bytes(a.kp.secret_key), {}};
    auto r1 = encrypt_packet(rx.pk, kPlain, EncryptOptions{.pqc_signer = &missing});
    REQUIRE_FALSE(r1.has_value());
    REQUIRE(r1.error().code == ErrorCode::SignatureKeySizeMismatch);

    PqcSignerConfig mismatched{a.type, Bytes(a.kp.secret_key), b.kp.public_key};
    auto r2 = encrypt_packet(rx.pk, kPlain, EncryptOptions{.pqc_signer = &mismatched});
    REQUIRE_FALSE(r2.has_value());
    REQUIRE(r2.error().code == ErrorCode::SignerBindingMismatch);

    auto kem = pqc::KEMFactory{}.create(pqc::KEMType::HYBRID_X25519_MLKEM1024);
    auto kkp = kem->generate_keypair();
    auto r3 = encrypt_packet_kem(pqc::KEMType::HYBRID_X25519_MLKEM1024, kkp.public_key, kPlain,
                                 EncryptOptions{.pqc_signer = &mismatched});
    REQUIRE_FALSE(r3.has_value());
    REQUIRE(r3.error().code == ErrorCode::SignerBindingMismatch);
}

TEST_CASE("signer binding: classical + PQC signer together", "[packet][binding][pqc]") {
    // Both signatures and both bindings on one packet. Every signature must
    // verify (NC-12): the Ed25519 one against its pin or its bound key, the
    // PQC one only against its pin, since the packet carries only the PQC
    // key id. So a receiver must pin the PQC signer, and the replay scope
    // must not depend on which subset is pinned. A stripped signature
    // leaves its binding behind and is rejected.
    init_once();
    auto rx = gen_x25519();
    MemSigner ed;
    PqcIdentity pq{pqc::SigType::HYBRID_ED25519_MLDSA87};
    TempReplayDB tx_db, rx_db;

    auto wire = encrypt_packet(rx.pk, kPlain,
        EncryptOptions{.signer = &ed, .replay_db = tx_db.get(), .pqc_signer = &pq.signer});
    REQUIRE(wire.has_value());
    const Packet p = parse(*wire);
    REQUIRE(p.flags == (FLAG_HAS_SIGNER_ED | FLAG_HAS_SIGNER_PQC | FLAG_HAS_SIG | FLAG_HAS_PQC_SIG));

    // The Ed25519 pin alone cannot verify the PQC signature.
    auto ed_only = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, DecryptOptions{.expected_signer_ed25519_pk = ed.pk()});
    REQUIRE_FALSE(ed_only.has_value());
    REQUIRE(ed_only.error().code == ErrorCode::SignatureUnverifiable);
    // The PQC pin alone: the Ed25519 signature verifies against its bound
    // key, but only the pinned PQC signer is reported.
    auto pq_only = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, DecryptOptions{.pqc_verifier = &pq.verifier});
    REQUIRE(plaintext_of(pq_only) == kPlain);
    REQUIRE_FALSE(pq_only->sender.ed25519_pk.has_value());
    REQUIRE(pq_only->sender.pqc.has_value());
    auto both = decrypt_packet(rx.pk, rx.sk.bytes(), *wire,
        DecryptOptions{.expected_signer_ed25519_pk = ed.pk(), .pqc_verifier = &pq.verifier});
    REQUIRE(plaintext_of(both) == kPlain);
    REQUIRE(both->sender.ed25519_pk == ed.pk());
    REQUIRE(both->sender.pqc.has_value());

    // Accepted once under both pins; a replay is caught under every pin set
    // that can verify the packet.
    REQUIRE(decrypt_packet(rx.pk, rx.sk.bytes(), *wire,
        DecryptOptions{.expected_signer_ed25519_pk = ed.pk(), .replay_db = rx_db.get(), .pqc_verifier = &pq.verifier}).has_value());
    for (const DecryptOptions& o : {
             DecryptOptions{.replay_db = rx_db.get(), .pqc_verifier = &pq.verifier},
             DecryptOptions{.expected_signer_ed25519_pk = ed.pk(), .replay_db = rx_db.get(), .pqc_verifier = &pq.verifier}}) {
        auto r = decrypt_packet(rx.pk, rx.sk.bytes(), *wire, o);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::ReplayDetected);
    }

    // A stripped signature leaves its binding, which the AEAD covers: the
    // packet is rejected as stripped under every pin set, before the replay
    // check.
    Packet no_pqc_sig = p;
    no_pqc_sig.flags &= static_cast<std::uint8_t>(~FLAG_HAS_PQC_SIG);
    no_pqc_sig.pqc_sig.clear();
    no_pqc_sig.pqc_sig_type = 0;
    Packet no_ed_sig = p;
    no_ed_sig.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
    no_ed_sig.signature.reset();
    for (const Packet* stripped : {&no_pqc_sig, &no_ed_sig}) {
        for (const DecryptOptions& o : {
                 DecryptOptions{.expected_signer_ed25519_pk = ed.pk(), .replay_db = rx_db.get()},
                 DecryptOptions{.replay_db = rx_db.get(), .pqc_verifier = &pq.verifier},
                 DecryptOptions{.expected_signer_ed25519_pk = ed.pk(), .replay_db = rx_db.get(), .pqc_verifier = &pq.verifier},
                 anonymous()}) {
            auto r = decrypt_packet(rx.pk, rx.sk.bytes(), reserialize(*stripped), o);
            REQUIRE_FALSE(r.has_value());
            REQUIRE(r.error().code == ErrorCode::SignatureMissing);
        }
    }
}

TEST_CASE("sender policy: the KEM path applies the same rules, ML-DSA-87 included",
          "[packet][security][sender-policy][pqc]") {
    init_once();
    auto kem = pqc::KEMFactory{}.create(pqc::KEMType::HYBRID_X25519_MLKEM1024);
    auto kp  = kem->generate_keypair();
    MemSigner  alice;
    const auto mldsa = make_pqc_path_signer(pqc::SigType::PURE_MLDSA87);
    const auto seal  = [&](const EncryptOptions& o) {
        auto wire = encrypt_packet_kem(pqc::KEMType::HYBRID_X25519_MLKEM1024, kp.public_key, kPlain, o);
        REQUIRE(wire.has_value());
        return std::move(*wire);
    };
    const auto dec = [&](const Bytes& wire, const DecryptOptions& o) {
        return decrypt_packet_kem(kp.public_key, kp.secret_key, wire, o);
    };
    const auto refused = [&](const Bytes& wire, const DecryptOptions& o, ErrorCode code) {
        auto r = dec(wire, o);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == code);
    };

    const Bytes unsigned_wire = seal(EncryptOptions{});
    const Bytes ed_wire       = seal(EncryptOptions{.signer = &alice});
    const Bytes mldsa_wire    = seal(EncryptOptions{.pqc_signer = &mldsa.signer});
    Packet stripped = parse(ed_wire);
    stripped.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
    stripped.signature.reset();

    refused(unsigned_wire, DecryptOptions{}, ErrorCode::SenderPolicyInvalid);
    auto anon = dec(unsigned_wire, anonymous());
    REQUIRE(plaintext_of(anon) == kPlain);
    REQUIRE_FALSE(anon->sender.authenticated());

    auto pinned = dec(ed_wire, DecryptOptions{.expected_signer_ed25519_pk = alice.pk()});
    REQUIRE(plaintext_of(pinned) == kPlain);
    REQUIRE(pinned->sender.ed25519_pk == alice.pk());
    // Another key pinned: the packet's own key signed it, and both are named.
    MemSigner  mallory;
    const auto other = dec(ed_wire, DecryptOptions{.expected_signer_ed25519_pk = mallory.pk()});
    REQUIRE_FALSE(other.has_value());
    REQUIRE(other.error().code == ErrorCode::UnexpectedSigner);
    REQUIRE(other.error().message == signed_by_other(alice.pk(), mallory.pk()));
    // Signed with ML-DSA-87 too: under another Ed25519 pin alone the ML-DSA
    // signature cannot be verified, so the packet is not named as Alice's.
    // With the ML-DSA key pinned as well it checks out and is, unless its
    // ML-DSA signature was damaged on the way.
    const Bytes both_wire = seal(EncryptOptions{.signer = &alice, .pqc_signer = &mldsa.signer});
    refused(both_wire, DecryptOptions{.expected_signer_ed25519_pk = mallory.pk()}, ErrorCode::SignatureVerifyFailed);
    const DecryptOptions other_and_mldsa{.expected_signer_ed25519_pk = mallory.pk(), .pqc_verifier = &mldsa.verifier};
    const auto named = dec(both_wire, other_and_mldsa);
    REQUIRE_FALSE(named.has_value());
    REQUIRE(named.error().code == ErrorCode::UnexpectedSigner);
    REQUIRE(named.error().message == signed_by_other(alice.pk(), mallory.pk()));
    Packet damaged = parse(both_wire);
    damaged.pqc_sig[100] ^= 0x01;
    refused(reserialize(damaged), other_and_mldsa, ErrorCode::SignatureVerifyFailed);
    auto unpinned = dec(ed_wire, anonymous());
    REQUIRE(plaintext_of(unpinned) == kPlain);
    REQUIRE_FALSE(unpinned->sender.authenticated());
    refused(reserialize(stripped), anonymous(), ErrorCode::SignatureMissing);

    // An ML-DSA-87 signature can be verified only against a pinned key.
    refused(mldsa_wire, anonymous(), ErrorCode::SignatureUnverifiable);
    refused(mldsa_wire, DecryptOptions{.expected_signer_ed25519_pk = alice.pk()}, ErrorCode::SignatureMissing);
    auto pq = dec(mldsa_wire, DecryptOptions{.pqc_verifier = &mldsa.verifier});
    REQUIRE(plaintext_of(pq) == kPlain);
    REQUIRE(pq->sender.pqc.has_value());
    REQUIRE(pq->sender.pqc->type == pqc::SigType::PURE_MLDSA87);
    REQUIRE(pq->sender.pqc->key_id == pqc_signer_id(pqc::SigType::PURE_MLDSA87, mldsa.verifier.public_key));
    REQUIRE_FALSE(pq->sender.ed25519_pk.has_value());
}
#endif
