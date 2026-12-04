// Packet-layer security tests for wire v4:
//   * every header field is authenticated by the AEAD (even unsigned packets),
//   * replay counters advance only after authentication,
//   * replay tracking fails closed without an authenticated sender,
//   * counters are scoped per pinned sender.
//
// These call the production entry points in src/protocol/messaging.cpp.

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "core/flags.hpp"
#include "core/types.hpp"
#include "hsm/inline/hsm_interface.hpp"
#include "protocol/keys.hpp"
#include "protocol/messaging.hpp"
#include "protocol/packet.hpp"
#include "protocol/packet_io.hpp"
#include "security/inline/rate_limiter.hpp"
#include "security/inline/replay_db.hpp"
#ifdef NOCTURNE_ENABLE_PQC
#include "pqc/kem/kem_factory.hpp"
#endif

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <sodium.h>

using namespace nocturne;

namespace {

void init_once() {
    static const bool ok = [] {
        if (sodium_init() < 0) return false;
        // The production limiter allows 10 requests/second per key; these
        // tests deliberately hammer a single receiver key.
        rate_limiting::RateLimitConfig cfg;
        cfg.max_requests_per_minute = 1u << 30;
        cfg.max_requests_per_hour   = 1u << 30;
        cfg.max_requests_per_day    = 1u << 30;
        cfg.burst_limit             = 1u << 30;
        rate_limiting::initialize(cfg);
        return true;
    }();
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
        db.emplace(path, key);
    }
    ~TempReplayDB() {
        db.reset();
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + ".tmp", ec);
        std::filesystem::remove(key, ec);
    }
    ReplayDB* get() { return &*db; }
};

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
    auto r = decrypt_packet(rx.pk, rx.sk, reserialize(p));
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
        auto wire = encrypt_packet(rx.pk, kPlain,
                                   EncryptOptions{.aad = kAad, .rotation_id = 5, .use_ratchet = ratchet});
        REQUIRE(wire.has_value());
        auto ok = decrypt_packet(rx.pk, rx.sk, *wire);
        REQUIRE(ok.has_value());
        REQUIRE(*ok == kPlain);

        for (const auto& [name, mutate] : header_mutations()) {
            CAPTURE(name);
            Packet p = parse(*wire);
            mutate(p);
            auto r = decrypt_packet(rx.pk, rx.sk, reserialize(p));
            REQUIRE_FALSE(r.has_value());
            REQUIRE(r.error().code == ErrorCode::AeadAuthFailed);
        }
        if (ratchet) {
            Packet p = parse(*wire);
            (*p.ratchet_pk)[0] ^= 1;
            auto r = decrypt_packet(rx.pk, rx.sk, reserialize(p));
            REQUIRE_FALSE(r.has_value());
        }
        // Dropping the ratchet flag (and its key) must also fail.
        if (ratchet) {
            Packet p = parse(*wire);
            p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_RATCHET);
            p.ratchet_pk.reset();
            auto r = decrypt_packet(rx.pk, rx.sk, reserialize(p));
            REQUIRE_FALSE(r.has_value());
        }
    }
}

TEST_CASE("packet v4: every single-bit flip of the wire bytes is rejected", "[packet][security]") {
    init_once();
    auto rx = gen_x25519();
    auto wire = encrypt_packet(rx.pk, kPlain, EncryptOptions{.aad = kAad, .use_ratchet = true});
    REQUIRE(wire.has_value());
    for (size_t i = 0; i < wire->size(); ++i) {
        for (int bit = 0; bit < 8; ++bit) {
            Bytes t = *wire;
            t[i] ^= static_cast<std::uint8_t>(1u << bit);
            auto r = decrypt_packet(rx.pk, rx.sk, t);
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

    auto r = decrypt_packet(rx.pk, rx.sk, *wire, DecryptOptions{.replay_db = rdb.get()});
    REQUIRE_FALSE(r.has_value());
    REQUIRE(r.error().code == ErrorCode::ReplaySenderUnauthenticated);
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

    REQUIRE(decrypt_packet(rx.pk, rx.sk, *p1, dec).value() == Bytes{1});
    auto again = decrypt_packet(rx.pk, rx.sk, *p1, dec);
    REQUIRE_FALSE(again.has_value());
    REQUIRE(again.error().code == ErrorCode::ReplayDetected);

    REQUIRE(decrypt_packet(rx.pk, rx.sk, *p3, dec).value() == Bytes{3});
    auto stale = decrypt_packet(rx.pk, rx.sk, *p2, dec);  // older than the high-water mark
    REQUIRE_FALSE(stale.has_value());
    REQUIRE(stale.error().code == ErrorCode::ReplayDetected);

    // Counter state survives a reopen of the database file.
    rx_db.db.reset();
    rx_db.db.emplace(rx_db.path, rx_db.key);
    const DecryptOptions dec2{.expected_signer_ed25519_pk = signer.pk(), .replay_db = rx_db.get()};
    auto after_reopen = decrypt_packet(rx.pk, rx.sk, *p3, dec2);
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
        auto r = decrypt_packet(rx.pk, rx.sk, reserialize(p), dec);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::SignatureVerifyFailed);
    }
    SECTION("genuine signer, ciphertext corrupted, counter = UINT64_MAX") {
        // Re-sign so the signature is valid but the AEAD tag is not.
        Packet p = parse(*good);
        p.counter = UINT64_MAX;
        p.ciphertext.back() ^= 1;
        p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
        p.signature.reset();
        REQUIRE(packet_io::attach_classical_signature(p, signer, "").has_value());
        auto r = decrypt_packet(rx.pk, rx.sk, reserialize(p), dec);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::AeadAuthFailed);
    }
    SECTION("genuine signer re-signs a raised counter without re-encrypting") {
        Packet p = parse(*good);
        p.counter = 1'000'000;
        p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
        p.signature.reset();
        REQUIRE(packet_io::attach_classical_signature(p, signer, "").has_value());
        auto r = decrypt_packet(rx.pk, rx.sk, reserialize(p), dec);
        REQUIRE_FALSE(r.has_value());
        REQUIRE(r.error().code == ErrorCode::AeadAuthFailed);
    }
    // In every case the genuine packet is still accepted afterwards.
    auto r = decrypt_packet(rx.pk, rx.sk, *good, dec);
    REQUIRE(r.has_value());
    REQUIRE(*r == kPlain);
}

TEST_CASE("packet v4: a second trusted signer cannot replay a re-signed packet", "[packet][replay][security]") {
    // The signer identity is not bound into the AEAD, so a correspondent the
    // receiver also trusts (Mallory) can strip Alice's signature and re-sign
    // her packet. Replay counters are therefore scoped per receiver (not per
    // signer), so the re-signed copy is still recognised as a replay.
    init_once();
    auto rx = gen_x25519();
    MemSigner alice, mallory;
    TempReplayDB alice_tx, rx_db;

    auto a1 = encrypt_packet(rx.pk, Bytes{1}, EncryptOptions{.signer = &alice, .replay_db = alice_tx.get()});
    REQUIRE(a1.has_value());
    REQUIRE(decrypt_packet(rx.pk, rx.sk, *a1,
        DecryptOptions{.expected_signer_ed25519_pk = alice.pk(), .replay_db = rx_db.get()}).has_value());

    Packet p = parse(*a1);
    p.flags &= static_cast<std::uint8_t>(~FLAG_HAS_SIG);
    p.signature.reset();
    REQUIRE(packet_io::attach_classical_signature(p, mallory, "").has_value());
    auto resigned = decrypt_packet(rx.pk, rx.sk, reserialize(p),
        DecryptOptions{.expected_signer_ed25519_pk = mallory.pk(), .replay_db = rx_db.get()});
    REQUIRE_FALSE(resigned.has_value());
    REQUIRE(resigned.error().code == ErrorCode::ReplayDetected);

    // And a packet signed by Mallory is never accepted under Alice's pin.
    auto m = encrypt_packet(rx.pk, Bytes{9}, EncryptOptions{.signer = &mallory});
    REQUIRE(m.has_value());
    auto cross = decrypt_packet(rx.pk, rx.sk, *m,
        DecryptOptions{.expected_signer_ed25519_pk = alice.pk(), .replay_db = rx_db.get()});
    REQUIRE_FALSE(cross.has_value());
    REQUIRE(cross.error().code == ErrorCode::SignatureVerifyFailed);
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
        return decrypt_packet(rx.pk, rx.sk, w, DecryptOptions{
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
                auto r = decrypt_packet(rx.pk, rx.sk, *w, dec);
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

TEST_CASE("ReplayDB: a failed persist rolls the counter back", "[replay]") {
    init_once();
    TempReplayDB t;
    REQUIRE(t.get()->advance_scoped("rx", std::nullopt, std::nullopt, 5));
    // Make persist_unlocked() fail: its temp file path is now a directory.
    const std::filesystem::path tmp = t.path.string() + ".tmp";
    std::filesystem::create_directory(tmp);
    REQUIRE_THROWS(t.get()->advance_scoped("rx", std::nullopt, std::nullopt, 9));
    REQUIRE(t.get()->get_scoped("rx", std::nullopt, std::nullopt) == 5);
    REQUIRE_THROWS(t.get()->advance_scoped("rx", std::string("new"), std::nullopt, 1));
    REQUIRE(t.get()->get_scoped("rx", std::string("new"), std::nullopt) == 0);
    std::filesystem::remove(tmp);
    REQUIRE(t.get()->advance_scoped("rx", std::nullopt, std::nullopt, 9));
    REQUIRE(t.get()->get_scoped("rx", std::nullopt, std::nullopt) == 9);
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
    auto ok = decrypt_packet_kem(pk, sk, *wire);
    REQUIRE(ok.has_value());
    REQUIRE(*ok == kPlain);

    for (const auto& [name, mutate] : header_mutations()) {
        CAPTURE(name);
        Packet p = parse(*wire);
        mutate(p);
        auto r = decrypt_packet_kem(pk, sk, reserialize(p));
        REQUIRE_FALSE(r.has_value());
    }
    // KEM ciphertext tampering.
    Packet p = parse(*wire);
    p.pqc_kem_ct[10] ^= 1;
    REQUIRE_FALSE(decrypt_packet_kem(pk, sk, reserialize(p)).has_value());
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

    auto unauth = decrypt_packet_kem(kp.public_key, kp.secret_key, *wire,
                                     DecryptOptions{.replay_db = rx_db.get()});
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
#endif
