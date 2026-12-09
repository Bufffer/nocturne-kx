// Double Ratchet (NocturneDR-v2) — functional, adversarial and end-to-end tests.
//
// Every failure-path test also asserts that the session state is
// byte-for-byte unchanged afterwards (via serialize_state()), because the
// implementation promises transactional decryption.

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "double_ratchet.hpp"
#include "core/file_io.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

#include <sodium.h>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#  include <aclapi.h>
#  include <sddl.h>
#  include <winioctl.h>
#else
#  include <cerrno>
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <unistd.h>
#  if defined(__linux__)
#    include <sys/inotify.h>
#  endif
#endif

using nocturne::DoubleRatchet;
using nocturne::RatchetMessage;
using nocturne::RatchetSessionManager;
using nocturne::SessionFileStatus;
using Catch::Matchers::ContainsSubstring;
namespace dr = nocturne::dr;

namespace {

using Bytes = std::vector<std::uint8_t>;

void init_sodium() {
    static const bool ok = sodium_init() >= 0;
    REQUIRE(ok);
}

DoubleRatchet::SharedSecret random_secret() {
    DoubleRatchet::SharedSecret s{};
    randombytes_buf(s.data(), s.size());
    return s;
}

struct Peers {
    DoubleRatchet alice;
    DoubleRatchet bob;
};

Peers make_peers(const DoubleRatchet::SharedSecret& secret) {
    auto bob_kp = DoubleRatchet::generate_keypair();
    // Braced initialisation runs left to right: the initiator reads the
    // public key before the responder takes the key pair over.
    return Peers{DoubleRatchet::initiator(secret, bob_kp.pk),
                 DoubleRatchet::responder(secret, std::move(bob_kp))};
}

Peers make_peers() { return make_peers(random_secret()); }

Bytes text(const std::string& s) { return Bytes(s.begin(), s.end()); }

template <typename Range>
bool all_zero(const Range& r) {
    return std::all_of(std::begin(r), std::end(r), [](std::uint8_t b) { return b == 0; });
}

Bytes snapshot(const DoubleRatchet& r) { return r.serialize_state(); }

// Decrypt must throw AND leave the state untouched.
void require_rejected(DoubleRatchet& r, const RatchetMessage& m, const Bytes& ad = {}) {
    const Bytes before = snapshot(r);
    REQUIRE_THROWS_AS(r.decrypt_message(m, ad), std::runtime_error);
    REQUIRE(snapshot(r) == before);
}

// get_state() returned a snapshot until 9d920f7. The live view is named
// state(), so a stale `const auto& s = dr.get_state();` fails to compile
// instead of silently aliasing the session (NKX-AUD-030-R6).
template <typename T>
concept HasGetState = requires(const T& t) { t.get_state(); };
static_assert(!HasGetState<DoubleRatchet>);
static_assert(std::is_same_v<decltype(std::declval<const DoubleRatchet&>().state()),
                             const nocturne::RatchetState&>);

}  // namespace

TEST_CASE("DR: state() is a live view and state().clone() a snapshot", "[dr]") {
    init_sodium();
    auto p = make_peers();
    const nocturne::RatchetState& live = p.bob.state();
    const nocturne::RatchetState before = p.bob.state().clone();
    REQUIRE_FALSE(before.has_recv_chain);
    REQUIRE(before.recv_message_count == 0);

    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("m"))) == text("m"));
    // The view shows the session as it is now; the snapshot does not move.
    CHECK(live.has_recv_chain);
    CHECK(live.recv_message_count == 1);
    CHECK(&live == &p.bob.state());
    CHECK_FALSE(before.has_recv_chain);
    CHECK(before.recv_message_count == 0);
}

TEST_CASE("DR: basic bidirectional conversation", "[dr][e2e]") {
    init_sodium();
    auto p = make_peers();

    auto m1 = p.alice.encrypt_message(text("hello bob"));
    REQUIRE(p.bob.decrypt_message(m1) == text("hello bob"));

    auto r1 = p.bob.encrypt_message(text("hi alice"));
    REQUIRE(p.alice.decrypt_message(r1) == text("hi alice"));

    auto m2 = p.alice.encrypt_message(text("second"));
    REQUIRE(p.bob.decrypt_message(m2) == text("second"));

    // Each direction change performs a DH ratchet step: new sender key.
    REQUIRE(r1.dh_public_key != m1.dh_public_key);
    REQUIRE(m2.dh_public_key != m1.dh_public_key);
    REQUIRE(m2.dh_public_key != r1.dh_public_key);
}

TEST_CASE("DR: long alternating conversation with varied sizes", "[dr][e2e]") {
    init_sodium();
    auto p = make_peers();
    std::mt19937 rng(0xD0B1E);
    std::set<std::array<std::uint8_t, 24>> nonces;

    for (int round = 0; round < 60; ++round) {
        const bool from_alice = (round % 2 == 0);
        DoubleRatchet& tx = from_alice ? p.alice : p.bob;
        DoubleRatchet& rx = from_alice ? p.bob : p.alice;
        const int burst = 1 + static_cast<int>(rng() % 4);
        for (int i = 0; i < burst; ++i) {
            Bytes pt(rng() % 300);  // includes the empty message
            for (auto& b : pt) b = static_cast<std::uint8_t>(rng());
            auto m = tx.encrypt_message(pt);
            REQUIRE(nonces.insert(m.nonce).second);  // nonce never repeats
            REQUIRE(rx.decrypt_message(m) == pt);
        }
    }
    REQUIRE(p.alice.get_skipped_message_count() == 0);
    REQUIRE(p.bob.get_skipped_message_count() == 0);
}

TEST_CASE("DR: the two directions use independent chains", "[dr][security]") {
    init_sodium();
    auto p = make_peers();

    auto a0 = p.alice.encrypt_message(text("a0"));
    REQUIRE(p.bob.decrypt_message(a0) == text("a0"));
    auto b0 = p.bob.encrypt_message(text("b0"));
    REQUIRE(p.alice.decrypt_message(b0) == text("b0"));

    const auto& sa = p.alice.state();
    const auto& sb = p.bob.state();
    // Alice's receiving chain is Bob's sending chain ...
    REQUIRE(sa.recv_chain_key == sb.send_chain_key);
    // ... and no chain key is shared across directions.
    REQUIRE(sa.send_chain_key != sb.send_chain_key);
    REQUIRE(sa.send_chain_key != sa.recv_chain_key);
    REQUIRE(sb.send_chain_key != sb.recv_chain_key);

    // A sender can never decrypt its own message (it would if both sides
    // shared one "send" chain, which was the original key-reuse bug).
    auto a1 = p.alice.encrypt_message(text("a1"));
    require_rejected(p.alice, a1);
    REQUIRE(p.bob.decrypt_message(a1) == text("a1"));
}

TEST_CASE("DR: out-of-order delivery within one chain", "[dr][e2e]") {
    init_sodium();
    auto p = make_peers();
    std::vector<RatchetMessage> msgs;
    for (int i = 0; i < 10; ++i) msgs.push_back(p.alice.encrypt_message(text("m" + std::to_string(i))));

    const std::vector<int> order = {5, 3, 9, 0, 1, 8, 2, 7, 4, 6};
    for (int idx : order) {
        REQUIRE(p.bob.decrypt_message(msgs[static_cast<size_t>(idx)]) == text("m" + std::to_string(idx)));
    }
    REQUIRE(p.bob.get_skipped_message_count() == 0);
}

TEST_CASE("DR: out-of-order delivery across DH ratchet steps", "[dr][e2e]") {
    init_sodium();
    auto p = make_peers();

    auto a0 = p.alice.encrypt_message(text("a0"));
    auto a1 = p.alice.encrypt_message(text("a1"));
    auto a2 = p.alice.encrypt_message(text("a2"));
    REQUIRE(p.bob.decrypt_message(a0) == text("a0"));

    auto b0 = p.bob.encrypt_message(text("b0"));
    REQUIRE(p.alice.decrypt_message(b0) == text("b0"));
    auto a3 = p.alice.encrypt_message(text("a3"));  // new chain, pn = 3
    REQUIRE(a3.prev_chain_count == 3);

    // Bob receives the new-chain message first: he must stash a1, a2.
    REQUIRE(p.bob.decrypt_message(a3) == text("a3"));
    REQUIRE(p.bob.get_skipped_message_count() == 2);
    REQUIRE(p.bob.decrypt_message(a2) == text("a2"));
    REQUIRE(p.bob.decrypt_message(a1) == text("a1"));
    REQUIRE(p.bob.get_skipped_message_count() == 0);

    // And the conversation keeps going.
    auto b1 = p.bob.encrypt_message(text("b1"));
    REQUIRE(p.alice.decrypt_message(b1) == text("b1"));
}

TEST_CASE("DR: replayed messages are rejected", "[dr][security]") {
    init_sodium();
    auto p = make_peers();
    auto m0 = p.alice.encrypt_message(text("m0"));
    auto m1 = p.alice.encrypt_message(text("m1"));
    auto m2 = p.alice.encrypt_message(text("m2"));

    REQUIRE(p.bob.decrypt_message(m0) == text("m0"));
    require_rejected(p.bob, m0);  // in-order replay

    REQUIRE(p.bob.decrypt_message(m2) == text("m2"));  // m1 now skipped
    REQUIRE(p.bob.decrypt_message(m1) == text("m1"));
    require_rejected(p.bob, m1);  // replay of a formerly-skipped message
    require_rejected(p.bob, m2);
}

TEST_CASE("DR: any modification is rejected and leaves state unchanged", "[dr][security]") {
    init_sodium();
    auto p = make_peers();
    const Bytes ad = text("session-binding");
    // Get both sides past the initial ratchet so every code path is live.
    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("x"), ad), ad) == text("x"));
    REQUIRE(p.alice.decrypt_message(p.bob.encrypt_message(text("y"), ad), ad) == text("y"));

    const auto m = p.alice.encrypt_message(text("the real message"), ad);

    SECTION("ciphertext bit flips (every byte)") {
        for (size_t i = 0; i < m.ciphertext.size(); ++i) {
            auto t = m;
            t.ciphertext[i] ^= 0x01;
            require_rejected(p.bob, t, ad);
        }
    }
    SECTION("truncated / extended ciphertext") {
        auto t = m; t.ciphertext.pop_back();
        require_rejected(p.bob, t, ad);
        t = m; t.ciphertext.push_back(0);
        require_rejected(p.bob, t, ad);
    }
    SECTION("nonce bit flips") {
        for (size_t i = 0; i < m.nonce.size(); ++i) {
            auto t = m;
            t.nonce[i] ^= 0x80;
            require_rejected(p.bob, t, ad);
        }
    }
    SECTION("ratchet public key bit flips") {
        for (size_t i = 0; i < m.dh_public_key.size(); ++i) {
            auto t = m;
            t.dh_public_key[i] ^= 0x01;
            require_rejected(p.bob, t, ad);
        }
    }
    SECTION("header counters") {
        auto t = m; t.message_count += 1;
        require_rejected(p.bob, t, ad);
        t = m; t.message_count += 500;
        require_rejected(p.bob, t, ad);
        t = m; t.prev_chain_count += 1;
        require_rejected(p.bob, t, ad);
    }
    SECTION("associated data") {
        require_rejected(p.bob, m, text("session-bindinG"));
        require_rejected(p.bob, m, {});
    }
    // After all the failed attempts the genuine message still decrypts.
    REQUIRE(p.bob.decrypt_message(m, ad) == text("the real message"));
}

TEST_CASE("DR: forged message under a new ratchet key does not corrupt the session", "[dr][security]") {
    init_sodium();
    auto p = make_peers();
    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("1"))) == text("1"));

    auto attacker = DoubleRatchet::generate_keypair();
    RatchetMessage forged{};
    forged.dh_public_key = attacker.pk;
    forged.prev_chain_count = 7;
    forged.message_count = 5;
    forged.ciphertext.assign(64, 0x42);
    randombytes_buf(forged.nonce.data(), forged.nonce.size());
    require_rejected(p.bob, forged);

    // Session continues normally in both directions.
    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("2"))) == text("2"));
    REQUIRE(p.alice.decrypt_message(p.bob.encrypt_message(text("3"))) == text("3"));
}

TEST_CASE("DR: low-order ratchet public keys are rejected", "[dr][security]") {
    init_sodium();
    auto p = make_peers();
    auto m = p.alice.encrypt_message(text("m"));

    // Points of small order on Curve25519 (and non-canonical encodings).
    const std::vector<dr::Pub> bad = {
        dr::Pub{},                                                  // 0
        [] { dr::Pub k{}; k[0] = 1; return k; }(),                  // 1
        [] { dr::Pub k{}; k.fill(0xFF); k[31] = 0x7F; k[0] = 0xEC; return k; }(),  // p-1
        [] { dr::Pub k{}; k.fill(0xFF); k[31] = 0x7F; k[0] = 0xED; return k; }(),  // p
        [] { dr::Pub k{}; k.fill(0xFF); k[31] = 0x7F; k[0] = 0xEE; return k; }(),  // p+1
    };
    for (const auto& k : bad) {
        auto t = m;
        t.dh_public_key = k;
        require_rejected(p.bob, t);
    }
    REQUIRE(p.bob.decrypt_message(m) == text("m"));
}

TEST_CASE("DR: skip limits and bounded skipped-key store", "[dr][security]") {
    init_sodium();
    auto p = make_peers();

    SECTION("a header claiming a gap above MAX_SKIP is rejected") {
        auto m = p.alice.encrypt_message(text("m"));
        auto t = m;
        t.message_count = dr::MAX_SKIP + 1;
        require_rejected(p.bob, t);
        REQUIRE(p.bob.decrypt_message(m) == text("m"));
    }

    SECTION("exactly MAX_SKIP is accepted; the oldest keys are evicted at the cap") {
        std::vector<RatchetMessage> msgs;
        for (std::uint32_t i = 0; i <= dr::MAX_SKIP + 5; ++i) {
            msgs.push_back(p.alice.encrypt_message(text(std::to_string(i))));
        }
        // Deliver #MAX_SKIP: keys 0..MAX_SKIP-1 are stashed (store is full).
        REQUIRE(p.bob.decrypt_message(msgs[dr::MAX_SKIP]) == text(std::to_string(dr::MAX_SKIP)));
        REQUIRE(p.bob.get_skipped_message_count() == dr::MAX_SKIPPED_KEYS);

        // Deliver #MAX_SKIP+5: four more keys stashed, four oldest evicted.
        REQUIRE(p.bob.decrypt_message(msgs[dr::MAX_SKIP + 5]) == text(std::to_string(dr::MAX_SKIP + 5)));
        REQUIRE(p.bob.get_skipped_message_count() == dr::MAX_SKIPPED_KEYS);

        for (int evicted = 0; evicted < 4; ++evicted) {
            require_rejected(p.bob, msgs[static_cast<size_t>(evicted)]);
        }
        REQUIRE(p.bob.decrypt_message(msgs[4]) == text("4"));
        REQUIRE(p.bob.decrypt_message(msgs[dr::MAX_SKIP + 2]) == text(std::to_string(dr::MAX_SKIP + 2)));
    }

    SECTION("a skip that exceeds MAX_SKIP after legitimate traffic is rejected") {
        std::vector<RatchetMessage> msgs;
        for (std::uint32_t i = 0; i <= dr::MAX_SKIP + 1; ++i) {
            msgs.push_back(p.alice.encrypt_message(text(std::to_string(i))));
        }
        require_rejected(p.bob, msgs[dr::MAX_SKIP + 1]);
        REQUIRE(p.bob.decrypt_message(msgs[0]) == text("0"));
        REQUIRE(p.bob.decrypt_message(msgs[dr::MAX_SKIP + 1]) == text(std::to_string(dr::MAX_SKIP + 1)));
    }
}

TEST_CASE("DR: malformed input never crashes", "[dr][security]") {
    init_sodium();
    auto p = make_peers();
    auto m = p.alice.encrypt_message(text("payload"));

    for (size_t len = 0; len < crypto_aead_xchacha20poly1305_ietf_ABYTES; ++len) {
        auto t = m;
        t.ciphertext.resize(len);
        require_rejected(p.bob, t);
    }
    auto t = m;
    t.message_count = UINT32_MAX;
    require_rejected(p.bob, t);
    t = m;
    t.prev_chain_count = UINT32_MAX;
    require_rejected(p.bob, t);

    REQUIRE(p.bob.decrypt_message(m) == text("payload"));
}

TEST_CASE("DR: responder cannot send before receiving", "[dr]") {
    init_sodium();
    auto p = make_peers();
    REQUIRE_THROWS_AS(p.bob.encrypt_message(text("too early")), std::runtime_error);
    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("first"))) == text("first"));
    REQUIRE_NOTHROW(p.bob.encrypt_message(text("now ok")));
}

TEST_CASE("DR: initiator rejects a header reusing the responder's initial key", "[dr][security]") {
    init_sodium();
    const auto secret = random_secret();
    auto bob_kp = DoubleRatchet::generate_keypair();
    auto alice = DoubleRatchet::initiator(secret, bob_kp.pk);

    // Before Alice has received anything her receiving chain does not exist
    // (its storage is all zero). A message that names Bob's initial key must
    // not be decrypted with a key derived from that zero chain key — anyone
    // could compute it. Build exactly that forgery: a genuinely valid AEAD
    // ciphertext under the zero-chain message key.
    const std::vector<std::uint8_t> ad = text("ad");
    for (std::uint32_t n : {0u, 3u}) {
        CAPTURE(n);
        dr::Key ck{};   // all-zero chain key
        dr::Key mk{};
        for (std::uint32_t i = 0; i <= n; ++i) dr::kdf_ck(ck, ck, mk);
        RatchetMessage forged{};
        forged.dh_public_key = bob_kp.pk;
        forged.prev_chain_count = 0;
        forged.message_count = n;
        randombytes_buf(forged.nonce.data(), forged.nonce.size());
        const Bytes pt = text("forged");
        const auto full_ad = dr::build_ad(ad, forged.dh_public_key, 0, n);
        forged.ciphertext.resize(pt.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
        unsigned long long clen = 0;
        REQUIRE(crypto_aead_xchacha20poly1305_ietf_encrypt(
                    forged.ciphertext.data(), &clen, pt.data(), pt.size(),
                    full_ad.data(), full_ad.size(), nullptr,
                    forged.nonce.data(), mk.data()) == 0);
        forged.ciphertext.resize(static_cast<size_t>(clen));
        require_rejected(alice, forged, ad);
    }
}

TEST_CASE("DR: x25519 helper rejects low-order points", "[dr][security]") {
    init_sodium();
    auto kp = DoubleRatchet::generate_keypair();
    const std::vector<dr::Pub> bad = {
        dr::Pub{},
        [] { dr::Pub k{}; k[0] = 1; return k; }(),
        // order-8 point (from the libsodium blocklist)
        dr::Pub{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3,
                0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32,
                0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
    };
    for (const auto& k : bad) {
        dr::Key out{};
        out.fill(0xAA);
        REQUIRE_THROWS_AS(dr::x25519(out, kp.sk, k), std::runtime_error);
        REQUIRE(out == dr::Key{});  // wiped on failure
    }
    dr::Key ok{};
    REQUIRE_NOTHROW(dr::x25519(ok, kp.sk, DoubleRatchet::generate_keypair().pk));
    REQUIRE(ok != dr::Key{});
}

TEST_CASE("DR: tampering with a message whose key is stored as skipped", "[dr][security]") {
    init_sodium();
    auto p = make_peers();
    auto m0 = p.alice.encrypt_message(text("m0"));
    auto m1 = p.alice.encrypt_message(text("m1"));
    REQUIRE(p.bob.decrypt_message(m1) == text("m1"));   // key for m0 is now stored
    REQUIRE(p.bob.get_skipped_message_count() == 1);

    for (size_t i = 0; i < m0.ciphertext.size(); ++i) {
        auto t = m0; t.ciphertext[i] ^= 0x01;
        require_rejected(p.bob, t);
    }
    auto t = m0; t.nonce[0] ^= 0x01;
    require_rejected(p.bob, t);
    require_rejected(p.bob, m0, text("wrong ad"));
    REQUIRE(p.bob.get_skipped_message_count() == 1);   // forged attempts did not consume it
    REQUIRE(p.bob.decrypt_message(m0) == text("m0"));
    REQUIRE(p.bob.get_skipped_message_count() == 0);
}

TEST_CASE("DR: a chain that ran to counter exhaustion still ratchets cleanly", "[dr][edge]") {
    // Bob sends until Ns == UINT32_MAX, then the DH ratchet carries
    // PN == UINT32_MAX in every header of his next chain. The receiver must
    // accept those headers (it previously rejected them, wedging the session).
    init_sodium();
    auto p = make_peers();
    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("a"))) == text("a"));
    REQUIRE(p.alice.decrypt_message(p.bob.encrypt_message(text("b"))) == text("b"));

    // Jump both ends of Bob's current sending chain to n = UINT32_MAX-1 by
    // editing the counters in the state blobs (chain keys are unaffected).
    constexpr size_t NS_OFF = 4 + 1 + 6 * 32;     // Ns
    constexpr size_t NR_OFF = NS_OFF + 4;          // Nr
    auto put = [](Bytes& b, size_t off, std::uint32_t v) {
        for (int i = 0; i < 4; ++i) b[off + static_cast<size_t>(i)] = static_cast<std::uint8_t>(v >> (8 * i));
    };
    Bytes bob_blob = p.bob.serialize_state();
    Bytes alice_blob = p.alice.serialize_state();
    put(bob_blob, NS_OFF, UINT32_MAX - 1);
    put(alice_blob, NR_OFF, UINT32_MAX - 1);
    auto bob = DoubleRatchet::deserialize_state(bob_blob);
    auto alice = DoubleRatchet::deserialize_state(alice_blob);
    REQUIRE((bob && alice));

    auto last = bob->encrypt_message(text("last"));
    REQUIRE(last.message_count == UINT32_MAX - 1);
    REQUIRE(alice->decrypt_message(last) == text("last"));
    REQUIRE_THROWS_AS(bob->encrypt_message(text("exhausted")), std::runtime_error);

    REQUIRE(bob->decrypt_message(alice->encrypt_message(text("reply"))) == text("reply"));
    auto next = bob->encrypt_message(text("new chain"));
    REQUIRE(next.prev_chain_count == UINT32_MAX);
    REQUIRE(next.message_count == 0);
    REQUIRE(alice->decrypt_message(next) == text("new chain"));

    // n == UINT32_MAX is never produced by a sender and is rejected.
    auto bogus = next; bogus.message_count = UINT32_MAX;
    require_rejected(*alice, bogus);
}

TEST_CASE("DR: inconsistent responder key pair is refused", "[dr]") {
    init_sodium();
    auto kp = DoubleRatchet::generate_keypair();
    kp.pk[0] ^= 1;
    REQUIRE_THROWS_AS(DoubleRatchet::responder(random_secret(), std::move(kp)), std::runtime_error);
    // The key pair was handed over, so it is consumed even though it was refused.
    CHECK(all_zero(kp.sk));
}

TEST_CASE("DR: the responder takes its ratchet key pair over and leaves no copy behind",
          "[dr][security]") {
    // NKX-AUD-030-R1: responder() and create_responder_session() took the
    // key pair by const reference and copied its secret key into the
    // session, so the caller kept a live copy of the initial ratchet private
    // key for as long as its key pair existed, after the session had
    // ratcheted past that key. std::move did not help: it bound to the
    // const reference.
    init_sodium();
    const auto secret = random_secret();

    SECTION("DoubleRatchet::responder") {
        auto bob_kp = DoubleRatchet::generate_keypair();
        auto alice = DoubleRatchet::initiator(secret, bob_kp.pk);
        auto bob = DoubleRatchet::responder(secret, std::move(bob_kp));
        CHECK(all_zero(bob_kp.sk));
        REQUIRE(bob.decrypt_message(alice.encrypt_message(text("m"))) == text("m"));
        REQUIRE(alice.decrypt_message(bob.encrypt_message(text("r"))) == text("r"));
    }
    SECTION("RatchetSessionManager::create_responder_session") {
        auto bob_kp = DoubleRatchet::generate_keypair();
        RatchetSessionManager alice;
        RatchetSessionManager bob;
        const auto id_a = alice.create_session(secret, bob_kp.pk);
        const auto id_b = bob.create_responder_session(secret, std::move(bob_kp));
        CHECK(all_zero(bob_kp.sk));
        REQUIRE(bob.decrypt_message(id_b, alice.encrypt_message(id_a, text("m"))) == text("m"));
    }
    SECTION("a reused prekey is copied deliberately, once per session") {
        const auto prekey = DoubleRatchet::generate_keypair();
        auto alice1 = DoubleRatchet::initiator(secret, prekey.pk);
        auto alice2 = DoubleRatchet::initiator(secret, prekey.pk);
        auto bob1 = DoubleRatchet::responder(secret, nocturne::RatchetKeyPair{prekey.pk, prekey.sk.clone()});
        auto bob2 = DoubleRatchet::responder(secret, nocturne::RatchetKeyPair{prekey.pk, prekey.sk.clone()});
        CHECK_FALSE(all_zero(prekey.sk));
        REQUIRE(bob1.decrypt_message(alice1.encrypt_message(text("1"))) == text("1"));
        REQUIRE(bob2.decrypt_message(alice2.encrypt_message(text("2"))) == text("2"));
    }
}

TEST_CASE("DR: different shared secrets cannot talk", "[dr][security]") {
    init_sodium();
    auto bob_kp = DoubleRatchet::generate_keypair();
    auto alice = DoubleRatchet::initiator(random_secret(), bob_kp.pk);
    auto bob = DoubleRatchet::responder(random_secret(), std::move(bob_kp));
    require_rejected(bob, alice.encrypt_message(text("m")));
}

TEST_CASE("DR: state serialization round trip mid-conversation", "[dr][e2e]") {
    init_sodium();
    auto p = make_peers();
    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("a"))) == text("a"));
    REQUIRE(p.alice.decrypt_message(p.bob.encrypt_message(text("b"))) == text("b"));

    auto s0 = p.alice.encrypt_message(text("s0"));
    auto s1 = p.alice.encrypt_message(text("s1"));
    auto s2 = p.alice.encrypt_message(text("s2"));
    REQUIRE(p.bob.decrypt_message(s2) == text("s2"));  // s0, s1 skipped
    REQUIRE(p.bob.get_skipped_message_count() == 2);

    const auto blob_a = p.alice.serialize_state();
    const auto blob_b = p.bob.serialize_state();
    auto alice2 = DoubleRatchet::deserialize_state(blob_a);
    auto bob2 = DoubleRatchet::deserialize_state(blob_b);
    REQUIRE(alice2.has_value());
    REQUIRE(bob2.has_value());
    REQUIRE(alice2->serialize_state() == blob_a);
    REQUIRE(bob2->serialize_state() == blob_b);

    REQUIRE(bob2->decrypt_message(s1) == text("s1"));
    REQUIRE(bob2->decrypt_message(s0) == text("s0"));
    REQUIRE(alice2->decrypt_message(bob2->encrypt_message(text("c"))) == text("c"));
    REQUIRE(bob2->decrypt_message(alice2->encrypt_message(text("d"))) == text("d"));

    // Fresh (never-used) states also round-trip.
    auto fresh = make_peers();
    REQUIRE(DoubleRatchet::deserialize_state(fresh.alice.serialize_state()).has_value());
    REQUIRE(DoubleRatchet::deserialize_state(fresh.bob.serialize_state()).has_value());
}

TEST_CASE("DR: state deserialization rejects malformed blobs", "[dr][security]") {
    init_sodium();
    auto p = make_peers();
    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("a"))) == text("a"));
    auto skipped_src = p.alice.encrypt_message(text("x"));
    (void)skipped_src;
    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("y"))) == text("y"));  // one skipped key
    const auto blob = p.bob.serialize_state();
    REQUIRE(DoubleRatchet::deserialize_state(blob).has_value());

    SECTION("every truncation") {
        for (size_t len = 0; len < blob.size(); ++len) {
            Bytes t(blob.begin(), blob.begin() + static_cast<std::ptrdiff_t>(len));
            REQUIRE_FALSE(DoubleRatchet::deserialize_state(t).has_value());
        }
    }
    SECTION("trailing byte") {
        auto t = blob; t.push_back(0);
        REQUIRE_FALSE(DoubleRatchet::deserialize_state(t).has_value());
    }
    SECTION("bad magic") {
        auto t = blob; t[0] ^= 1;
        REQUIRE_FALSE(DoubleRatchet::deserialize_state(t).has_value());
    }
    SECTION("invalid flag combinations") {
        for (int f = 0; f < 256; ++f) {
            const bool valid = f == 0x01 || f == 0x07 || f == 0x0F;
            auto t = blob; t[4] = static_cast<std::uint8_t>(f);
            if (!valid) REQUIRE_FALSE(DoubleRatchet::deserialize_state(t).has_value());
        }
    }
    SECTION("public key not matching the private key") {
        auto t = blob; t[4 + 1 + 32] ^= 1;  // first byte of DHs.pk
        REQUIRE_FALSE(DoubleRatchet::deserialize_state(t).has_value());
    }
    SECTION("skipped count larger than the payload or the cap") {
        const size_t count_off = 4 + 1 + 6 * 32 + 12;
        auto t = blob; t[count_off] = 2;  // claims 2 entries, has 1
        REQUIRE_FALSE(DoubleRatchet::deserialize_state(t).has_value());
        t = blob; t[count_off] = 0xFF; t[count_off + 1] = 0xFF; t[count_off + 2] = 0xFF; t[count_off + 3] = 0xFF;
        REQUIRE_FALSE(DoubleRatchet::deserialize_state(t).has_value());
    }
    SECTION("random garbage") {
        std::mt19937 rng(1234);
        for (int i = 0; i < 2000; ++i) {
            Bytes t(rng() % 400);
            for (auto& b : t) b = static_cast<std::uint8_t>(rng());
            if (i % 2 == 0 && t.size() >= 4) std::copy(dr::kStateMagic, dr::kStateMagic + 4, t.begin());
            REQUIRE_NOTHROW((void)DoubleRatchet::deserialize_state(t));
        }
    }
}

TEST_CASE("DR: randomized lossy, reordering, duplicating network", "[dr][e2e]") {
    init_sodium();
    for (std::uint32_t seed : {1u, 2u, 3u, 42u, 2024u}) {
        CAPTURE(seed);
        std::mt19937 rng(seed);
        auto p = make_peers();

        struct InFlight { RatchetMessage msg; Bytes pt; bool delivered{false}; };
        std::deque<InFlight> to_bob, to_alice;
        bool bob_has_received = false;
        int delivered = 0, duplicates = 0, dropped = 0;

        auto deliver = [&](std::deque<InFlight>& q, DoubleRatchet& rx) {
            if (q.empty()) return;
            // Pick among the oldest few in flight => bounded reordering.
            const size_t window = std::min<size_t>(q.size(), 8);
            const size_t idx = rng() % window;
            auto& f = q[idx];
            const auto roll = static_cast<unsigned>(rng() % 100);
            if (!f.delivered && roll < 2) {          // permanent loss
                q.erase(q.begin() + static_cast<std::ptrdiff_t>(idx));
                ++dropped;
                return;
            }
            if (f.delivered) {                       // duplicate delivery
                require_rejected(rx, f.msg);
                ++duplicates;
                q.erase(q.begin() + static_cast<std::ptrdiff_t>(idx));
                return;
            }
            REQUIRE(rx.decrypt_message(f.msg) == f.pt);
            f.delivered = true;
            ++delivered;
            if (&rx == &p.bob) bob_has_received = true;
            if (roll >= 10) q.erase(q.begin() + static_cast<std::ptrdiff_t>(idx));  // else keep for a later duplicate
        };

        for (int step = 0; step < 3000; ++step) {
            const auto action = static_cast<unsigned>(rng() % 4);
            if (action == 0) {
                Bytes pt(rng() % 64);
                for (auto& b : pt) b = static_cast<std::uint8_t>(rng());
                to_bob.push_back({p.alice.encrypt_message(pt), pt});
            } else if (action == 1 && bob_has_received) {
                Bytes pt(rng() % 64);
                for (auto& b : pt) b = static_cast<std::uint8_t>(rng());
                to_alice.push_back({p.bob.encrypt_message(pt), pt});
            } else if (action == 2) {
                deliver(to_bob, p.bob);
            } else {
                deliver(to_alice, p.alice);
            }
        }
        while (!to_bob.empty()) deliver(to_bob, p.bob);
        while (!to_alice.empty()) deliver(to_alice, p.alice);
        REQUIRE(delivered > 1000);
        REQUIRE(duplicates > 0);
        REQUIRE(dropped > 0);
    }
}

TEST_CASE("DR: a moved-from session is reset and cannot fork the chain", "[dr][security]") {
    // NKX-AUD-030: the defaulted move left the source with every key and
    // is_initialized == true, so the old object could still encrypt, under
    // the same message key as the new one.
    init_sodium();
    auto p = make_peers();
    REQUIRE(p.bob.decrypt_message(p.alice.encrypt_message(text("a"))) == text("a"));

    DoubleRatchet alice = std::move(p.alice);
    REQUIRE_FALSE(p.alice.is_initialized());
    REQUIRE_THROWS_AS(p.alice.encrypt_message(text("fork")), std::runtime_error);
    REQUIRE(p.bob.decrypt_message(alice.encrypt_message(text("b"))) == text("b"));

    // Move-assignment: the destination's session is replaced, the source reset.
    auto q = make_peers();
    alice = std::move(q.alice);
    REQUIRE_FALSE(q.alice.is_initialized());
    REQUIRE_THROWS_AS(q.alice.encrypt_message(text("fork")), std::runtime_error);
    REQUIRE(q.bob.decrypt_message(alice.encrypt_message(text("c"))) == text("c"));
}

TEST_CASE("DR: sessions keep working while a std::vector reallocates them", "[dr][e2e]") {
    // Reallocation relocates every session. DoubleRatchet's move is noexcept,
    // so this moves them; a throwing move would make std::vector copy the
    // secret state instead (std::move_if_noexcept).
    init_sodium();
    std::vector<DoubleRatchet> alices;
    std::vector<DoubleRatchet> bobs;
    std::vector<std::vector<RatchetMessage>> early;  // their keys sit in bob's skipped store
    std::size_t reallocations = 0;
    for (int i = 0; i < 40; ++i) {
        const std::string n = std::to_string(i);
        const auto secret = random_secret();
        auto bob_kp = DoubleRatchet::generate_keypair();
        const auto capacity = alices.capacity();
        alices.push_back(DoubleRatchet::initiator(secret, bob_kp.pk));
        bobs.push_back(DoubleRatchet::responder(secret, std::move(bob_kp)));
        if (alices.capacity() != capacity) ++reallocations;

        DoubleRatchet& a = alices.back();
        DoubleRatchet& b = bobs.back();
        std::vector<RatchetMessage> held;
        held.push_back(a.encrypt_message(text("early0 " + n)));
        held.push_back(a.encrypt_message(text("early1 " + n)));
        REQUIRE(b.decrypt_message(a.encrypt_message(text("late " + n))) == text("late " + n));
        early.push_back(std::move(held));
    }
    REQUIRE(reallocations >= 3);

    for (std::size_t i = 0; i < alices.size(); ++i) {
        const std::string n = std::to_string(i);
        REQUIRE(bobs[i].get_skipped_message_count() == 2);
        REQUIRE(bobs[i].decrypt_message(early[i][1]) == text("early1 " + n));
        REQUIRE(bobs[i].decrypt_message(early[i][0]) == text("early0 " + n));
        REQUIRE(alices[i].decrypt_message(bobs[i].encrypt_message(text("reply " + n))) == text("reply " + n));
        REQUIRE(bobs[i].decrypt_message(alices[i].encrypt_message(text("again " + n))) == text("again " + n));
    }
}

TEST_CASE("DR: session managers exchange messages in memory", "[dr][e2e]") {
    // Managers keep sessions in memory only (NKX-AUD-010). The conversation
    // that used to cross a save and a restart now stays in memory, with a
    // late message and its replay.
    init_sodium();
    const auto secret = random_secret();
    auto bob_kp = DoubleRatchet::generate_keypair();
    const Bytes ad = text("ad");
    RatchetSessionManager ma;
    RatchetSessionManager mb;
    const auto id_a = ma.create_session(secret, bob_kp.pk);
    const auto id_b = mb.create_responder_session(secret, std::move(bob_kp));
    REQUIRE(mb.decrypt_message(id_b, ma.encrypt_message(id_a, text("one"), ad), ad) == text("one"));
    REQUIRE(ma.decrypt_message(id_a, mb.encrypt_message(id_b, text("two"), ad), ad) == text("two"));
    const RatchetMessage late = ma.encrypt_message(id_a, text("delivered late"), ad);
    REQUIRE(mb.decrypt_message(id_b, ma.encrypt_message(id_a, text("three"), ad), ad) == text("three"));
    REQUIRE(mb.decrypt_message(id_b, late, ad) == text("delivered late"));
    REQUIRE_THROWS_AS(mb.decrypt_message(id_b, late, ad), std::runtime_error);  // replay
    REQUIRE(ma.decrypt_message(id_a, mb.encrypt_message(id_b, text("four"), ad), ad) == text("four"));
    ma.remove_session(id_a);
    CHECK_FALSE(ma.has_session(id_a));
    CHECK_THROWS_AS(ma.encrypt_message(id_a, text("gone")), std::runtime_error);
}

// ---------------------------------------------------------------------------
// Session storage (NKX-AUD-010). A manager given a storage path wrote every
// session, private keys included, to "<id>.dr" in plaintext with default
// permissions, also from its destructor, and loaded such files back without
// an integrity check, with one nullopt for every kind of failure.
// Persistence is disabled until sealed storage lands.
// ---------------------------------------------------------------------------

namespace {

/// A fresh path under the system temp directory, not created here. The
/// destructor removes whatever ends up there.
struct TempPath {
    std::filesystem::path path;

    TempPath() {
        std::array<std::uint8_t, 8> tag{};
        randombytes_buf(tag.data(), tag.size());
        std::string suffix;
        for (auto b : tag) {
            suffix += "0123456789abcdef"[b >> 4];
            suffix += "0123456789abcdef"[b & 0x0F];
        }
        path = std::filesystem::temp_directory_path() / ("nocturne-dr-test-" + suffix);
    }
    TempPath(const TempPath&) = delete;
    TempPath& operator=(const TempPath&) = delete;
    ~TempPath() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

/// The names of the regular files under @p dir, recursively; none when it
/// does not exist.
std::vector<std::string> files_under(const std::filesystem::path& dir) {
    std::vector<std::string> names;
    if (!std::filesystem::exists(dir)) return names;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dir)) {
        if (entry.is_regular_file()) names.push_back(entry.path().filename().string());
    }
    return names;
}

/// A session file as RatchetSessionManager wrote it until NKX-AUD-010:
/// "DRS2" | u32le length | the NDR2 state blob, all in plaintext. Key
/// material, so it stays in a SecretBytes.
nocturne::SecretBytes legacy_session_file(const DoubleRatchet& r) {
    const nocturne::SecretBytes blob{r.serialize_state()};
    const auto n = static_cast<std::uint32_t>(blob.size());
    const std::array<std::uint8_t, 8> header{
        'D', 'R', 'S', '2',
        static_cast<std::uint8_t>(n), static_cast<std::uint8_t>(n >> 8),
        static_cast<std::uint8_t>(n >> 16), static_cast<std::uint8_t>(n >> 24)};
    nocturne::SecretBytes file(header.size() + blob.size());
    std::memcpy(file.data(), header.data(), header.size());
    std::memcpy(file.data() + header.size(), blob.data(), blob.size());
    return file;
}

/// The first @p n bytes of @p bytes, padded with zero bytes when @p n is
/// larger.
nocturne::SecretBytes resized(const nocturne::SecretBytes& bytes, std::size_t n) {
    nocturne::SecretBytes out(n);
    if (n != 0 && !bytes.empty()) std::memcpy(out.data(), bytes.data(), std::min(n, bytes.size()));
    return out;
}

/// Fixtures are written the way any remaining writer of session state must
/// write: write_secret_file() creates an owner-only temporary file
/// exclusively, flushes it and renames it into place, with no
/// remove-then-rename fallback.
void write_fixture(const std::filesystem::path& p, const nocturne::SecretBytes& bytes) {
    nocturne::write_secret_file(p, nocturne::as_view(bytes));
}

/// Whether @p p still holds exactly @p expected, with the same modification
/// time.
bool unchanged(const std::filesystem::path& p, const nocturne::SecretBytes& expected,
               std::filesystem::file_time_type mtime) {
    const nocturne::SecretBytes now{nocturne::read_all(p)};
    return now == expected && std::filesystem::last_write_time(p) == mtime;
}

// A default-constructed refusal claims nothing about any file.
static_assert(nocturne::SessionFileRefusal{}.status == SessionFileStatus::Unreadable);
static_assert(nocturne::SessionFileRefusal{}.message.empty());

/// Whether @p p is refused as Foreign for not being a regular file, which
/// the inspector neither follows nor reads.
bool refused_as_not_regular(const std::filesystem::path& p) {
    const nocturne::SessionFileRefusal refusal = RatchetSessionManager::inspect_session_file(p);
    UNSCOPED_INFO(p.filename().string() << ": status " << static_cast<int>(refusal.status) << ", \""
                                        << refusal.message << '"');
    return refusal.status == SessionFileStatus::Foreign &&
           refusal.message.find("not a regular file") != std::string_view::npos;
}

#if defined(_WIN32)
/// A junction at @p link that leads to @p target: a mount-point reparse
/// point, which anyone who may create a directory can set, no privilege
/// needed. Removed, never followed, when it goes out of scope.
class Junction {
public:
    Junction(std::filesystem::path link, const std::filesystem::path& target) : path_(std::move(link)) {
        std::filesystem::create_directory(path_);
        // REPARSE_DATA_BUFFER's mount-point form (ntifs.h, which user-mode
        // headers lack): tag | u16 data length | u16 reserved | u16 offset
        // and length of the substitute name, then of the print name | both
        // names, each ending in a NUL.
        const std::wstring print = std::filesystem::absolute(target).wstring();
        const std::wstring subst = L"\\??\\" + print;
        const std::size_t subst_bytes = subst.size() * sizeof(wchar_t);
        const std::size_t print_bytes = print.size() * sizeof(wchar_t);
        const std::size_t names = subst_bytes + sizeof(wchar_t) + print_bytes + sizeof(wchar_t);
        std::vector<std::uint8_t> buf(16 + names);
        const auto put16 = [&buf](std::size_t at, std::size_t v) {
            const auto w = static_cast<WORD>(v);
            std::memcpy(buf.data() + at, &w, sizeof w);
        };
        const DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
        std::memcpy(buf.data(), &tag, sizeof tag);
        put16(4, 8 + names);
        put16(8, 0);
        put16(10, subst_bytes);
        put16(12, subst_bytes + sizeof(wchar_t));
        put16(14, print_bytes);
        std::memcpy(buf.data() + 16, subst.c_str(), subst_bytes + sizeof(wchar_t));
        std::memcpy(buf.data() + 16 + subst_bytes + sizeof(wchar_t), print.c_str(), print_bytes + sizeof(wchar_t));
        const HANDLE dir = ::CreateFileW(path_.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                         FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        REQUIRE(dir != INVALID_HANDLE_VALUE);
        DWORD unused = 0;
        const BOOL set = ::DeviceIoControl(dir, FSCTL_SET_REPARSE_POINT, buf.data(),
                                           static_cast<DWORD>(buf.size()), nullptr, 0, &unused, nullptr);
        ::CloseHandle(dir);
        REQUIRE(set);
    }
    ~Junction() { ::RemoveDirectoryW(path_.c_str()); }
    Junction(const Junction&) = delete;
    Junction& operator=(const Junction&) = delete;

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_;
};

/// A file symbolic link at @p link to @p target, removed, never followed,
/// when it goes out of scope. error() is ERROR_PRIVILEGE_NOT_HELD where
/// this process may not create one: without SeCreateSymbolicLinkPrivilege
/// that takes Developer Mode.
class Symlink {
public:
    Symlink(std::filesystem::path link, const std::wstring& target) : path_(std::move(link)) {
        // Windows before 10 1703 rejects the flag as an invalid parameter.
        for (const DWORD flags : {DWORD{SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE}, DWORD{0}}) {
            if (::CreateSymbolicLinkW(path_.c_str(), target.c_str(), flags)) {
                error_ = ERROR_SUCCESS;
                return;
            }
            error_ = ::GetLastError();
            if (error_ != ERROR_INVALID_PARAMETER) return;
        }
    }
    ~Symlink() {
        if (error_ == ERROR_SUCCESS) ::DeleteFileW(path_.c_str());
    }
    Symlink(const Symlink&) = delete;
    Symlink& operator=(const Symlink&) = delete;

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }
    [[nodiscard]] DWORD error() const noexcept { return error_; }

private:
    std::filesystem::path path_;
    DWORD error_ = ERROR_SUCCESS;
};

/// A named-pipe server waiting for its first client, to tell whether
/// anything connected.
class PipeServer {
public:
    explicit PipeServer(std::wstring name) : name_(std::move(name)) {
        pipe_ = ::CreateNamedPipeW(name_.c_str(),
                                   PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                   PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, 1, 0, 0, 0, nullptr);
        connect_.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (pipe_ != INVALID_HANDLE_VALUE && connect_.hEvent != nullptr) {
            waiting_ = !::ConnectNamedPipe(pipe_, &connect_) && ::GetLastError() == ERROR_IO_PENDING;
        }
    }
    ~PipeServer() {
        if (waiting_) {
            // The pending connect writes to connect_ until it completes.
            ::CancelIoEx(pipe_, &connect_);
            DWORD unused = 0;
            ::GetOverlappedResult(pipe_, &connect_, &unused, TRUE);
        }
        if (pipe_ != INVALID_HANDLE_VALUE) ::CloseHandle(pipe_);
        if (connect_.hEvent != nullptr) ::CloseHandle(connect_.hEvent);
    }
    PipeServer(const PipeServer&) = delete;
    PipeServer& operator=(const PipeServer&) = delete;

    [[nodiscard]] const std::wstring& name() const noexcept { return name_; }
    /// Whether the server is waiting for a client: false when it could not
    /// be set up.
    [[nodiscard]] bool waiting() const noexcept { return waiting_; }
    /// Whether a client has connected, if only for a moment.
    [[nodiscard]] bool client_connected() const noexcept {
        return ::WaitForSingleObject(connect_.hEvent, 0) == WAIT_OBJECT_0;
    }
    /// What the server gets when it impersonates its client: ERROR_SUCCESS
    /// for a token it can open, which identifies the client or lets the
    /// server act as it. ERROR_CANNOT_IMPERSONATE: the client left no
    /// context to impersonate; ERROR_CANT_OPEN_ANONYMOUS: an anonymous one.
    [[nodiscard]] DWORD impersonation_error() const noexcept {
        if (!::ImpersonateNamedPipeClient(pipe_)) return ::GetLastError();
        HANDLE token = nullptr;
        const DWORD error =
            ::OpenThreadToken(::GetCurrentThread(), TOKEN_QUERY, TRUE, &token) ? ERROR_SUCCESS : ::GetLastError();
        ::RevertToSelf();
        if (token != nullptr) ::CloseHandle(token);
        return error;
    }

private:
    std::wstring name_;
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    OVERLAPPED connect_{};
    bool waiting_ = false;
};

/// The error an ordinary reader gets when it opens @p p: CreateFileW for
/// GENERIC_READ, sharing reading, without backup semantics. ERROR_SUCCESS
/// when it can open it.
DWORD ordinary_open_error(const std::filesystem::path& p) {
    const HANDLE h = ::CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                   FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return ::GetLastError();
    ::CloseHandle(h);
    return ERROR_SUCCESS;
}

/// While in scope, @p p has a protected DACL that lets everyone read its
/// attributes and nothing more (its owner keeps READ_CONTROL and
/// WRITE_DAC): what it is can be examined, its bytes cannot be read. The
/// earlier DACL is put back when it goes out of scope.
class AttributesOnlyAcl {
public:
    explicit AttributesOnlyAcl(std::filesystem::path p) : path_(std::move(p)) {
        PSECURITY_DESCRIPTOR saved = nullptr;
        REQUIRE(::GetNamedSecurityInfoW(path_.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr,
                                        nullptr, &saved_dacl_, nullptr, &saved) == ERROR_SUCCESS);
        saved_.reset(saved);
        SECURITY_DESCRIPTOR_CONTROL control = 0;
        DWORD revision = 0;
        REQUIRE(::GetSecurityDescriptorControl(saved, &control, &revision));
        saved_protected_ = (control & SE_DACL_PROTECTED) != 0;
        // Everyone (WD): FILE_READ_ATTRIBUTES | SYNCHRONIZE.
        PSECURITY_DESCRIPTOR sd = nullptr;
        REQUIRE(::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;0x00100080;;;WD)", SDDL_REVISION_1,
                                                                       &sd, nullptr));
        const LocalMemory attributes_only{sd};
        BOOL present = FALSE;
        BOOL defaulted = FALSE;
        PACL dacl = nullptr;
        REQUIRE(::GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted));
        REQUIRE(set_dacl(dacl, true) == ERROR_SUCCESS);
    }
    ~AttributesOnlyAcl() { set_dacl(saved_dacl_, saved_protected_); }
    AttributesOnlyAcl(const AttributesOnlyAcl&) = delete;
    AttributesOnlyAcl& operator=(const AttributesOnlyAcl&) = delete;

private:
    struct LocalFreer {
        void operator()(void* memory) const noexcept { ::LocalFree(memory); }
    };
    using LocalMemory = std::unique_ptr<void, LocalFreer>;

    DWORD set_dacl(PACL dacl, bool protect) const {
        std::wstring name = path_.wstring();  // SetNamedSecurityInfoW takes a mutable name
        return ::SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT,
                                       DACL_SECURITY_INFORMATION | (protect ? PROTECTED_DACL_SECURITY_INFORMATION
                                                                            : UNPROTECTED_DACL_SECURITY_INFORMATION),
                                       nullptr, nullptr, dacl, nullptr);
    }

    std::filesystem::path path_;
    LocalMemory saved_;          // owns the security descriptor that holds saved_dacl_
    PACL saved_dacl_ = nullptr;
    bool saved_protected_ = false;
};

/// While in scope, SeBackupPrivilege is enabled in this process's token
/// where the token holds it, as an elevated administrator's does (Cygwin
/// enables it in such processes). Its earlier state is put back when it
/// goes out of scope.
class BackupPrivilege {
public:
    BackupPrivilege() {
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token_)) {
            token_ = nullptr;
            return;
        }
        TOKEN_PRIVILEGES enable{};
        enable.PrivilegeCount = 1;
        enable.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (!::LookupPrivilegeValueW(nullptr, L"SeBackupPrivilege", &enable.Privileges[0].Luid)) return;
        DWORD size = 0;
        // It succeeds with ERROR_NOT_ALL_ASSIGNED where the token does not
        // hold the privilege. previous_ lists what it changed: nothing, if
        // the privilege was enabled already.
        enabled_ = ::AdjustTokenPrivileges(token_, FALSE, &enable, sizeof previous_, &previous_, &size) &&
                   ::GetLastError() == ERROR_SUCCESS;
    }
    ~BackupPrivilege() {
        if (enabled_) ::AdjustTokenPrivileges(token_, FALSE, &previous_, 0, nullptr, nullptr);
        if (token_ != nullptr) ::CloseHandle(token_);
    }
    BackupPrivilege(const BackupPrivilege&) = delete;
    BackupPrivilege& operator=(const BackupPrivilege&) = delete;

    [[nodiscard]] bool enabled() const noexcept { return enabled_; }

private:
    HANDLE token_ = nullptr;
    TOKEN_PRIVILEGES previous_{};
    bool enabled_ = false;
};

/// That inspect_session_file() calls @p file Unreadable, and leaves it
/// unchanged, where an ordinary reader is refused too: while another handle
/// holds it and shares nothing, while another handle may write it, and
/// while its ACL lets this process read its attributes alone. Each case
/// also checks that an ordinary reader is refused; where it is not, the
/// case cannot tell anything about the inspector.
void check_unreadable_where_an_ordinary_reader_is_refused(const std::filesystem::path& file,
                                                         const nocturne::SecretBytes& legacy,
                                                         std::filesystem::file_time_type mtime) {
    SECTION("another handle holds it and shares nothing") {
        const HANDLE held = ::CreateFileW(file.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                                          FILE_ATTRIBUTE_NORMAL, nullptr);
        REQUIRE(held != INVALID_HANDLE_VALUE);
        const DWORD ordinary = ordinary_open_error(file);
        const nocturne::SessionFileRefusal refusal = RatchetSessionManager::inspect_session_file(file);
        ::CloseHandle(held);
        CHECK(ordinary == ERROR_SHARING_VIOLATION);
        CHECK(refusal.status == SessionFileStatus::Unreadable);
    }
    SECTION("another handle may write it") {
        // It shares reading, but a reader that shares no writing is refused.
        const HANDLE writer = ::CreateFileW(file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        REQUIRE(writer != INVALID_HANDLE_VALUE);
        const DWORD ordinary = ordinary_open_error(file);
        const nocturne::SessionFileRefusal refusal = RatchetSessionManager::inspect_session_file(file);
        ::CloseHandle(writer);
        CHECK(ordinary == ERROR_SHARING_VIOLATION);
        CHECK(refusal.status == SessionFileStatus::Unreadable);
    }
    SECTION("its ACL lets this process read its attributes alone") {
        const AttributesOnlyAcl acl{file};
        CHECK(ordinary_open_error(file) == ERROR_ACCESS_DENIED);
        CHECK(RatchetSessionManager::inspect_session_file(file).status == SessionFileStatus::Unreadable);
    }
    CHECK(unchanged(file, legacy, mtime));
}
#endif

}  // namespace

TEST_CASE("DR: a storage path without a storage-key provider is refused", "[dr][security][storage]") {
    // Sealed storage needs a storage-key provider, and there is none yet,
    // so any storage path is refused, before anything is created on disk.
    init_sodium();
    const TempPath dir;
    REQUIRE_THROWS_AS(RatchetSessionManager(dir.path.string()), std::invalid_argument);
    REQUIRE_THROWS_WITH(RatchetSessionManager(dir.path.string()),
                        ContainsSubstring("storage-key provider") && ContainsSubstring("NKX-AUD-010"));
    CHECK_FALSE(std::filesystem::exists(dir.path));
}

TEST_CASE("DR: should a storage path be accepted again, destroying the manager writes no session state",
          "[dr][security][storage]") {
    // The destructor saved every session to "<id>.dr" in plaintext: the DH
    // ratchet private key, the root and chain keys and the skipped message
    // keys; at c0c267d this check failed on the <id>.dr it left. Today the
    // constructor refuses every storage path (see the test above), so the
    // body below does not run and the check holds trivially. The test
    // guards the destructor for when a storage path is accepted again:
    // destroying a manager must still write no session state.
    init_sodium();
    const TempPath dir;
    const auto secret = random_secret();
    auto bob_kp = DoubleRatchet::generate_keypair();
    {
        std::optional<RatchetSessionManager> alice;
        try {
            alice.emplace(dir.path.string());
        } catch (const std::invalid_argument&) {
            // Refused, as the test above requires.
        }
        if (alice) {
            RatchetSessionManager bob;
            const auto id_a = alice->create_session(secret, bob_kp.pk);
            const auto id_b = bob.create_responder_session(secret, std::move(bob_kp));
            REQUIRE(bob.decrypt_message(id_b, alice->encrypt_message(id_a, text("m"))) == text("m"));
            REQUIRE(alice->decrypt_message(id_a, bob.encrypt_message(id_b, text("r"))) == text("r"));
        }
    }
    CHECK(files_under(dir.path).empty());
}

TEST_CASE("DR: a plaintext session file is refused explicitly and left untouched",
          "[dr][security][storage]") {
    init_sodium();
    const TempPath dir;
    std::filesystem::create_directories(dir.path);
    auto [alice, bob] = make_peers();
    // Mid-conversation, with a skipped message key stored: the first
    // message is never delivered.
    static_cast<void>(alice.encrypt_message(text("skipped")));
    REQUIRE(bob.decrypt_message(alice.encrypt_message(text("later"))) == text("later"));
    REQUIRE(bob.get_skipped_message_count() == 1);
    const nocturne::SecretBytes legacy = legacy_session_file(bob);
    const auto file = dir.path / "00112233445566778899aabbccddeeff.dr";
    write_fixture(file, legacy);
    const auto mtime = std::filesystem::last_write_time(file);

    const nocturne::SessionFileRefusal refusal = RatchetSessionManager::inspect_session_file(file);
    CHECK(refusal.status == SessionFileStatus::PlaintextRefused);
    const std::string message{refusal.message};
    CHECK_THAT(message, ContainsSubstring("plaintext session files are no longer read"));
    CHECK_THAT(message, ContainsSubstring("migration"));
    CHECK_THAT(message, ContainsSubstring("NKX-AUD-010"));
    CHECK(unchanged(file, legacy, mtime));
}

TEST_CASE("DR: missing, foreign, corrupt and plaintext session files are told apart",
          "[dr][security][storage]") {
    // The loader returned the same nullopt for all of them.
    using namespace std::string_view_literals;
    init_sodium();
    const TempPath dir;
    std::filesystem::create_directories(dir.path);
    auto [alice, bob] = make_peers();
    REQUIRE(bob.decrypt_message(alice.encrypt_message(text("m"))) == text("m"));
    const nocturne::SecretBytes legacy = legacy_session_file(bob);
    const std::size_t len = legacy.size();
    const auto inspect = [](const std::filesystem::path& p) {
        return RatchetSessionManager::inspect_session_file(p).status;
    };
    // Writes the fixture, examines it, and requires it to be left as it was.
    // A damaged file with a session-file magic may still hold plaintext
    // keys, and its message must say so; a shorter one holds none.
    const auto check = [&](const std::string& name, const nocturne::SecretBytes& bytes,
                           SessionFileStatus expected) {
        INFO("fixture: " << name);
        const auto p = dir.path / name;
        write_fixture(p, bytes);
        const auto mtime = std::filesystem::last_write_time(p);
        const nocturne::SessionFileRefusal refusal = RatchetSessionManager::inspect_session_file(p);
        CHECK(refusal.status == expected);
        if (expected == SessionFileStatus::Corrupt) {
            const bool magic = bytes.size() >= 4 && (std::memcmp(bytes.data(), "DRS1", 4) == 0 ||
                                                     std::memcmp(bytes.data(), "DRS2", 4) == 0);
            CHECK((refusal.message.find("may still contain plaintext key material") !=
                   std::string_view::npos) == magic);
        }
        CHECK(unchanged(p, bytes, mtime));
    };
    // serialize_state()'s layout: a fixed part, then one entry per skipped
    // message key. Bob holds none.
    constexpr std::size_t kFixed = 4 + 1 + 6 * 32 + 4 * 4;  // 213
    constexpr std::size_t kEntry = 32 + 4 + 32;
    constexpr std::size_t kCountAt = 8 + kFixed - 4;        // 217: the skipped-key count
    REQUIRE(len == 8 + kFixed);
    // @p bytes with the u32le field at @p offset set to @p value.
    const auto with_u32 = [](nocturne::SecretBytes bytes, std::size_t offset, std::size_t value) {
        for (std::size_t i = 0; i < 4; ++i) {
            bytes.data()[offset + i] = static_cast<std::uint8_t>(value >> (8 * i));
        }
        return bytes;
    };
    // Bob's file with @p k skipped-key entries (zero bytes) appended, and
    // the length and the count to match.
    const auto with_entries = [&](std::size_t k) {
        const std::size_t n = kFixed + k * kEntry;
        return with_u32(with_u32(resized(legacy, 8 + n), 4, n), kCountAt, k);
    };
    const auto bytes_of = [](std::string_view s) {
        nocturne::SecretBytes out(s.size());
        if (!s.empty()) std::memcpy(out.data(), s.data(), s.size());
        return out;
    };
    const auto edited = [&legacy](std::size_t offset, std::uint8_t value) {
        nocturne::SecretBytes copy = legacy.clone();
        copy.data()[offset] = value;
        return copy;
    };

    SECTION("missing") {
        CHECK(inspect(dir.path / "absent.dr") == SessionFileStatus::Missing);
        CHECK(inspect(dir.path / "no-such-dir" / "absent.dr") == SessionFileStatus::Missing);
    }
    SECTION("foreign") {
        check("text.dr", bytes_of("not a session file\n"), SessionFileStatus::Foreign);
        const auto subdir = dir.path / "directory.dr";
        std::filesystem::create_directory(subdir);
        CHECK(inspect(subdir) == SessionFileStatus::Foreign);
        CHECK(std::filesystem::is_directory(subdir));
    }
    SECTION("corrupt") {
        check("empty.dr", nocturne::SecretBytes{}, SessionFileStatus::Corrupt);
        check("short.dr", bytes_of("DR"), SessionFileStatus::Corrupt);
        check("magic-only.dr", bytes_of("DRS2"), SessionFileStatus::Corrupt);
        check("header-only.dr", resized(legacy, 8), SessionFileStatus::Corrupt);
        check("truncated.dr", resized(legacy, len - 1), SessionFileStatus::Corrupt);
        check("trailing-byte.dr", resized(legacy, len + 1), SessionFileStatus::Corrupt);
        check("length.dr", edited(4, static_cast<std::uint8_t>(legacy.data()[4] + 1)),
              SessionFileStatus::Corrupt);
        check("state-magic.dr", edited(8, 'X'), SessionFileStatus::Corrupt);
        check("unknown-flag.dr", edited(12, static_cast<std::uint8_t>(legacy.data()[12] | 0x10)),
              SessionFileStatus::Corrupt);
        // The skipped-key count (offset 8 + 209) disagrees with the length.
        check("count.dr", edited(217, static_cast<std::uint8_t>(legacy.data()[217] + 1)),
              SessionFileStatus::Corrupt);
        // A length that matches the file size but not the NDR2 layout:
        // zero, shorter than the fixed part, not a whole number of entries,
        // more entries than MAX_SKIPPED_KEYS.
        check("length-0.dr", with_u32(resized(legacy, 8), 4, 0), SessionFileStatus::Corrupt);
        check("length-5.dr", with_u32(resized(legacy, 8 + 5), 4, 5), SessionFileStatus::Corrupt);
        check("length-214.dr", with_u32(resized(legacy, 8 + kFixed + 1), 4, kFixed + 1),
              SessionFileStatus::Corrupt);
        check("count-1001.dr", with_entries(dr::MAX_SKIPPED_KEYS + 1), SessionFileStatus::Corrupt);
        // An <id>.dr.tmp that an interrupted save left behind: torn, with
        // most of the plaintext state still in it.
        const std::string tmp = "00112233445566778899aabbccddeeff.dr.tmp";
        check(tmp, resized(legacy, len / 2), SessionFileStatus::Corrupt);
        CHECK_THAT(std::string{RatchetSessionManager::inspect_session_file(dir.path / tmp).message},
                   ContainsSubstring("Remove it"));
    }
    SECTION("flags") {
        // Exactly the flags that deserialize_state() accepts make a
        // plaintext session file; every other combination of the four flag
        // bits, and an unknown bit, is Corrupt.
        for (unsigned f = 0; f <= 0x1F; ++f) {
            const auto flags = static_cast<std::uint8_t>(f);
            nocturne::SecretBytes blob{bob.serialize_state()};
            blob.data()[4] = flags;
            const bool parsed = DoubleRatchet::deserialize_state(blob.bytes()).has_value();
            INFO("flags " << f);
            CHECK(parsed == (flags == 0x01 || flags == 0x07 || flags == 0x0F));
            check("flags-" + std::to_string(f) + ".dr", edited(12, flags),
                  parsed ? SessionFileStatus::PlaintextRefused : SessionFileStatus::Corrupt);
        }
    }
    SECTION("plaintext") {
        check("legacy.dr", legacy, SessionFileStatus::PlaintextRefused);
        // v1.0.0-alpha wrote "DRS1" | u32le length | state.
        check("alpha.dr", bytes_of("DRS1\x03\x00\x00\x00" "abc"sv), SessionFileStatus::PlaintextRefused);
        // The most skipped message keys a state holds.
        check("count-1000.dr", with_entries(dr::MAX_SKIPPED_KEYS), SessionFileStatus::PlaintextRefused);
        // A complete <id>.dr.tmp: an earlier version's save wrote it whole,
        // then its rename failed or the process stopped before the rename.
        // It holds the whole plaintext state, and its message says to
        // remove it, as a torn one's does.
        const std::string tmp = "00112233445566778899aabbccddeeff.dr.tmp";
        check(tmp, legacy, SessionFileStatus::PlaintextRefused);
        CHECK_THAT(std::string{RatchetSessionManager::inspect_session_file(dir.path / tmp).message},
                   ContainsSubstring("<id>.dr.tmp") && ContainsSubstring("remove it"));
    }
}

TEST_CASE("DR: a session file that cannot be opened is reported unreadable", "[dr][security][storage]") {
    // An open or read failure is neither a missing nor a corrupt file.
    init_sodium();
    const TempPath dir;
    std::filesystem::create_directories(dir.path);
    auto [alice, bob] = make_peers();
    REQUIRE(bob.decrypt_message(alice.encrypt_message(text("m"))) == text("m"));
    const nocturne::SecretBytes legacy = legacy_session_file(bob);
    const auto file = dir.path / "00112233445566778899aabbccddeeff.dr";
    write_fixture(file, legacy);
    const auto mtime = std::filesystem::last_write_time(file);
    // Readable, the same file is a plaintext session file.
    REQUIRE(RatchetSessionManager::inspect_session_file(file).status == SessionFileStatus::PlaintextRefused);
#if defined(_WIN32)
    check_unreadable_where_an_ordinary_reader_is_refused(file, legacy, mtime);
#else
    // No read permission. That proves nothing where the process may read
    // the file anyway: as root, with CAP_DAC_OVERRIDE or
    // CAP_DAC_READ_SEARCH, or on a file system that ignores modes (some
    // FUSE and drvfs mounts, MSYS2's noacl mounts). A probe open says which.
    REQUIRE(::chmod(file.c_str(), 0) == 0);
    const int probe = ::open(file.c_str(), O_RDONLY | O_CLOEXEC);
    if (probe >= 0) {
        ::close(probe);
        REQUIRE(::chmod(file.c_str(), 0600) == 0);
        SKIP("mode 000 does not stop this process from reading the file: root, CAP_DAC_OVERRIDE or "
             "CAP_DAC_READ_SEARCH, or a file system that ignores modes");
    }
    const nocturne::SessionFileRefusal refusal = RatchetSessionManager::inspect_session_file(file);
    REQUIRE(::chmod(file.c_str(), 0600) == 0);
    CHECK(refusal.status == SessionFileStatus::Unreadable);
    CHECK(unchanged(file, legacy, mtime));
#endif
}

#if defined(_WIN32)
TEST_CASE("DR: with SeBackupPrivilege enabled, the inspector reads no more than an ordinary reader",
          "[dr][security][storage]") {
    // Backup semantics let a process with SeBackupPrivilege enabled read a
    // file past its ACL. Observed on GitHub's build-windows job at 43acf21
    // (run 48248826136), which runs ctest under an MSYS2 shell: while
    // another handle held the file without sharing, the inspector of that
    // commit, which opened the file for GENERIC_READ with backup
    // semantics, returned PlaintextRefused instead of Unreadable. The
    // working hypothesis, unproven: the test ran elevated with
    // SeBackupPrivilege enabled, and backup semantics took that open past
    // the sharing mode. The run logged neither the privilege state nor how
    // the open got past. If the runner lets every reader past a handle
    // that shares nothing, the ordinary-reader checks fail as well.
    // Without the privilege (no elevation) backup semantics change
    // nothing, so this case cannot tell.
    const BackupPrivilege backup;
    if (!backup.enabled()) {
        SKIP("this process cannot enable SeBackupPrivilege: its token does not hold it (not elevated)");
    }
    init_sodium();
    const TempPath dir;
    std::filesystem::create_directories(dir.path);
    auto [alice, bob] = make_peers();
    REQUIRE(bob.decrypt_message(alice.encrypt_message(text("m"))) == text("m"));
    const nocturne::SecretBytes legacy = legacy_session_file(bob);
    const auto file = dir.path / "00112233445566778899aabbccddeeff.dr";
    write_fixture(file, legacy);
    const auto mtime = std::filesystem::last_write_time(file);
    REQUIRE(RatchetSessionManager::inspect_session_file(file).status == SessionFileStatus::PlaintextRefused);
    check_unreadable_where_an_ordinary_reader_is_refused(file, legacy, mtime);
}
#endif

TEST_CASE("DR: a link or special file at the session-file path is Foreign and never followed",
          "[dr][security][storage]") {
    // Whoever may write the directory can put a link or a special file
    // where a session file is looked for. Followed or opened, it took the
    // inspector to another file, a device or a named pipe. Only the path's
    // last component is checked: links in the directories above it are
    // followed.
    init_sodium();
    const TempPath dir;
    std::filesystem::create_directories(dir.path);
    auto [alice, bob] = make_peers();
    REQUIRE(bob.decrypt_message(alice.encrypt_message(text("m"))) == text("m"));
    const nocturne::SecretBytes legacy = legacy_session_file(bob);
    const auto target = dir.path / "00112233445566778899aabbccddeeff.dr";
    write_fixture(target, legacy);
    const auto mtime = std::filesystem::last_write_time(target);
    REQUIRE(RatchetSessionManager::inspect_session_file(target).status == SessionFileStatus::PlaintextRefused);
    const auto real = dir.path / "real";
    std::filesystem::create_directory(real);
    write_fixture(real / target.filename(), legacy);

#if defined(_WIN32)
    SECTION("a junction to a directory, and one to nothing") {
        // Followed, the junction to nothing was Missing.
        const Junction to_directory{dir.path / "junction.dr", real};
        const Junction to_nothing{dir.path / "dangling-junction.dr", dir.path / "absent"};
        CHECK(refused_as_not_regular(to_directory.path()));
        CHECK(refused_as_not_regular(to_nothing.path()));
    }
    SECTION("a named pipe") {
        // Given directly, a pipe path is opened: its server learns that a
        // client came, and the client's process id. It gets no token that
        // identifies the client, let alone one to act as it.
        const PipeServer server{L"\\\\.\\pipe\\" + dir.path.filename().wstring()};
        REQUIRE(server.waiting());
        CHECK(refused_as_not_regular(server.name()));
        REQUIRE(server.client_connected());
        const DWORD impersonation = server.impersonation_error();
        CAPTURE(impersonation);
        CHECK((impersonation == ERROR_CANNOT_IMPERSONATE || impersonation == ERROR_CANT_OPEN_ANONYMOUS));
    }
    SECTION("a junction in a parent directory is followed") {
        const Junction parent{dir.path / "parent", real};
        CHECK(RatchetSessionManager::inspect_session_file(parent.path() / target.filename()).status ==
              SessionFileStatus::PlaintextRefused);
    }
#else
    SECTION("a symbolic link to a session file, and a dangling one") {
        // Followed, they were PlaintextRefused and Missing.
        std::filesystem::create_symlink(target, dir.path / "link.dr");
        std::filesystem::create_symlink(dir.path / "absent.dr", dir.path / "dangling.dr");
        CHECK(refused_as_not_regular(dir.path / "link.dr"));
        CHECK(refused_as_not_regular(dir.path / "dangling.dr"));
    }
    SECTION("a FIFO, and a symbolic link to one, without waiting for a writer") {
        // Opened for reading without O_NONBLOCK, a FIFO blocks until a
        // writer comes; the ctest timeout catches such a hang.
        const auto fifo = dir.path / "fifo.dr";
        REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
        std::filesystem::create_symlink(fifo, dir.path / "link-to-fifo.dr");
        CHECK(refused_as_not_regular(fifo));
        CHECK(refused_as_not_regular(dir.path / "link-to-fifo.dr"));
    }
    SECTION("a symbolic link to a device") {
        std::filesystem::create_symlink("/dev/null", dir.path / "link-to-device.dr");
        CHECK(refused_as_not_regular(dir.path / "link-to-device.dr"));
    }
    SECTION("a symbolic link in a parent directory is followed") {
        std::filesystem::create_directory_symlink(real, dir.path / "parent");
        CHECK(RatchetSessionManager::inspect_session_file(dir.path / "parent" / target.filename()).status ==
              SessionFileStatus::PlaintextRefused);
    }
#endif
    CHECK(unchanged(target, legacy, mtime));
}

#if defined(_WIN32)
TEST_CASE("DR: a Windows symbolic link at the session-file path is Foreign and never followed",
          "[dr][security][storage]") {
    init_sodium();
    const TempPath dir;
    std::filesystem::create_directories(dir.path);
    auto [alice, bob] = make_peers();
    REQUIRE(bob.decrypt_message(alice.encrypt_message(text("m"))) == text("m"));
    const nocturne::SecretBytes legacy = legacy_session_file(bob);
    const auto target = dir.path / "00112233445566778899aabbccddeeff.dr";
    write_fixture(target, legacy);

    const Symlink link{dir.path / "link.dr", target.wstring()};
    if (link.error() == ERROR_PRIVILEGE_NOT_HELD) {
        SKIP("this process may not create symbolic links: it lacks SeCreateSymbolicLinkPrivilege, "
             "and Developer Mode is off");
    }
    REQUIRE(link.error() == ERROR_SUCCESS);
    // Followed, it was PlaintextRefused.
    CHECK(refused_as_not_regular(link.path()));

    // Followed, a link to a named pipe connected to the pipe's server, which
    // learns when this process looked and its process id.
    const PipeServer server{L"\\\\.\\pipe\\" + dir.path.filename().wstring()};
    REQUIRE(server.waiting());
    const Symlink pipe_link{dir.path / "pipe-link.dr", server.name()};
    REQUIRE(pipe_link.error() == ERROR_SUCCESS);
    CHECK(refused_as_not_regular(pipe_link.path()));
    CHECK_FALSE(server.client_connected());
}
#endif

#if defined(__linux__)
TEST_CASE("DR: a FIFO at the session-file path, or a symbolic link to one, is never opened",
          "[dr][security][storage]") {
    // Opening is not harmless: it releases a writer waiting on a FIFO, and
    // on a device it runs the driver's open routine. inotify reports every
    // open of the FIFO.
    init_sodium();
    const TempPath dir;
    std::filesystem::create_directories(dir.path);
    const auto fifo = dir.path / "fifo.dr";
    const auto link = dir.path / "link.dr";
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    std::filesystem::create_symlink(fifo, link);
    const int watch = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (watch < 0) SKIP("inotify is not available here: " << std::strerror(errno));
    struct Closer {
        int fd;
        ~Closer() { ::close(fd); }
    } const closer{watch};
    REQUIRE(::inotify_add_watch(watch, fifo.c_str(), IN_OPEN) >= 0);

    CHECK(refused_as_not_regular(fifo));
    CHECK(refused_as_not_regular(link));

    // No IN_OPEN event is queued: neither inspection opened the FIFO.
    alignas(inotify_event) char events[4096];
    const ::ssize_t got = ::read(watch, events, sizeof events);
    const int err = errno;
    CHECK(got == -1);
    CHECK(err == EAGAIN);
}
#endif
