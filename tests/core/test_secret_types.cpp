// Secret-holding types (NKX-AUD-030).
//
// Compile time: no type that holds a secret key can be copied, and every
// one of them moves without throwing, so std::vector moves it (instead of
// copying the secret) when it reallocates.
// Run time: a move leaves the source wiped, wipe() clears the bytes, and
// the wrappers hand their bytes to the primitives by reference.
//
// Destruction is not inspected directly: reading an object's storage after
// its lifetime has ended is undefined behaviour, and the optimiser treats
// that memory as dead. Every destructor calls the wipe() tested here.

#include <catch2/catch_test_macros.hpp>

#include "core/secret.hpp"
#include "core/types.hpp"
#include "double_ratchet.hpp"
#include "handshake.hpp"
#include "pqc/kem/kem_interface.hpp"
#include "pqc/sig/sig_interface.hpp"
#include "protocol/keys.hpp"
#include "protocol/packet.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <type_traits>
#include <utility>
#include <vector>

#include <sodium.h>

namespace {

using Bytes = std::vector<std::uint8_t>;
using Key32 = std::array<std::uint8_t, 32>;

template <typename T>
constexpr bool kMoveOnlyNoThrow =
    !std::is_copy_constructible_v<T> && !std::is_copy_assignable_v<T> &&
    std::is_nothrow_move_constructible_v<T> && std::is_nothrow_move_assignable_v<T>;

void init_sodium() { REQUIRE(sodium_init() >= 0); }

template <typename Range>
bool all_zero(const Range& r) {
    return std::all_of(std::begin(r), std::end(r), [](std::uint8_t b) { return b == 0; });
}

/// Test-only snapshot of a buffer, for comparisons.
template <typename Range>
Bytes bytes_of(const Range& r) {
    return Bytes(std::begin(r), std::end(r));
}

nocturne::Secret<32> random_secret() {
    nocturne::Secret<32> s;
    randombytes_buf(s.data(), s.size());
    return s;
}

}  // namespace

// ---------------------------------------------------------------------------
// Secret / SecretBytes
// ---------------------------------------------------------------------------

static_assert(kMoveOnlyNoThrow<nocturne::Secret<32>>);
static_assert(kMoveOnlyNoThrow<nocturne::SecretBytes>);
// No implicit way out to a plain container (NKX-AUD-030-R3): copy
// initialisation (`Key32 k = kp.sk;`, a by-value parameter) and reference
// binding both fail, so neither a silent copy nor a hidden exposure compiles.
static_assert(!std::is_convertible_v<const nocturne::Secret<32>&, Key32>);
static_assert(!std::is_convertible_v<const nocturne::Secret<32>&, const Key32&>);
static_assert(!std::is_constructible_v<Key32, const nocturne::Secret<32>&>);
static_assert(!std::is_convertible_v<const nocturne::SecretBytes&, Bytes>);
static_assert(!std::is_convertible_v<const nocturne::SecretBytes&, const Bytes&>);
static_assert(!std::is_constructible_v<Bytes, const nocturne::SecretBytes&>);
// bytes() is the named exposure: a reference, never on a temporary.
template <typename T>
concept ExposesBytes = requires(T&& t) { std::forward<T>(t).bytes(); };
static_assert(ExposesBytes<const nocturne::Secret<32>&>);
static_assert(!ExposesBytes<nocturne::Secret<32>>);
static_assert(std::is_same_v<decltype(std::declval<const nocturne::Secret<32>&>().bytes()), const Key32&>);
static_assert(ExposesBytes<const nocturne::SecretBytes&>);
static_assert(!ExposesBytes<nocturne::SecretBytes>);
static_assert(std::is_same_v<decltype(std::declval<const nocturne::SecretBytes&>().bytes()), const Bytes&>);
// A non-owning view is still fine: it copies nothing.
static_assert(std::is_convertible_v<const nocturne::Secret<32>&, nocturne::BytesView>);
// A SecretBytes adopts an rvalue buffer; copying an lvalue key is explicit.
static_assert(std::is_convertible_v<Bytes&&, nocturne::SecretBytes>);
static_assert(!std::is_convertible_v<Bytes&, nocturne::SecretBytes>);
static_assert(!std::is_convertible_v<const Bytes&, nocturne::SecretBytes>);

TEST_CASE("Secret: a move leaves the source zeroed", "[secret]") {
    init_sodium();
    auto a = random_secret();
    const Bytes before = bytes_of(a);
    REQUIRE_FALSE(all_zero(a));

    nocturne::Secret<32> b{std::move(a)};
    CHECK(all_zero(a));
    CHECK(bytes_of(b) == before);

    auto c = random_secret();
    c = std::move(b);  // c's old bytes are overwritten in place
    CHECK(all_zero(b));
    CHECK(bytes_of(c) == before);
}

TEST_CASE("Secret: wipe(), clone() and constant-time equality", "[secret]") {
    init_sodium();
    auto a = random_secret();
    auto b = a.clone();  // the only way to copy
    CHECK(a == b);
    b.data()[31] ^= 1;
    CHECK_FALSE(a == b);

    a.wipe();
    CHECK(all_zero(a));
    CHECK(a == nocturne::Secret<32>{});
    CHECK(a.size() == 32);
}

TEST_CASE("Secret: hands its bytes to the primitives without a copy", "[secret]") {
    const nocturne::Secret<32> s;
    const Key32& as_array = s.bytes();
    CHECK(as_array.data() == s.data());
    const nocturne::BytesView as_view = s;
    CHECK(as_view.data() == s.data());
    CHECK(as_view.size() == 32);
}

TEST_CASE("SecretBytes: adopts a buffer; a move leaves the source empty", "[secret]") {
    init_sodium();
    Bytes raw(100);
    randombytes_buf(raw.data(), raw.size());
    const Bytes before = raw;
    const std::uint8_t* const storage = raw.data();

    nocturne::SecretBytes a{std::move(raw)};
    CHECK(a.data() == storage);  // adopted, not copied
    CHECK(bytes_of(a) == before);

    nocturne::SecretBytes b{std::move(a)};
    CHECK(a.empty());
    CHECK(b.data() == storage);

    nocturne::SecretBytes c{Bytes(7, 0xAA)};
    c = std::move(b);  // wipes c's old 7 bytes, then takes b's buffer
    CHECK(b.empty());
    CHECK(c.data() == storage);
    const Bytes& as_vector = c.bytes();
    CHECK(as_vector.data() == storage);

    const auto d = c.clone();
    CHECK(d == c);
    CHECK(d.data() != c.data());
    c.wipe();
    CHECK(c.empty());
    CHECK_FALSE(d == c);

    const nocturne::SecretBytes z{16};
    CHECK(z.size() == 16);
    CHECK(all_zero(z));
}

// ---------------------------------------------------------------------------
// Classical key pairs (core/types.hpp)
// ---------------------------------------------------------------------------

static_assert(kMoveOnlyNoThrow<nocturne::X25519KeyPair>);
static_assert(kMoveOnlyNoThrow<nocturne::Ed25519KeyPair>);
// The public halves stay plain, cheap values.
static_assert(std::is_trivially_copyable_v<decltype(nocturne::X25519KeyPair::pk)>);
static_assert(std::is_trivially_copyable_v<decltype(nocturne::Ed25519KeyPair::pk)>);

TEST_CASE("Classical key pairs: a move wipes the source's secret key", "[secret][keys]") {
    init_sodium();

    SECTION("X25519") {
        auto kp = nocturne::gen_x25519();
        const auto pk = kp.pk;
        const Bytes sk = bytes_of(kp.sk);
        nocturne::X25519KeyPair moved{std::move(kp)};
        CHECK(all_zero(kp.sk));
        CHECK(bytes_of(moved.sk) == sk);
        std::array<std::uint8_t, crypto_kx_PUBLICKEYBYTES> derived{};
        REQUIRE(crypto_scalarmult_base(derived.data(), moved.sk.data()) == 0);
        CHECK(derived == pk);
    }
    SECTION("Ed25519") {
        auto kp = nocturne::gen_ed25519();
        const auto pk = kp.pk;
        const Bytes sk = bytes_of(kp.sk);
        nocturne::Ed25519KeyPair moved;
        moved = std::move(kp);
        CHECK(all_zero(kp.sk));
        CHECK(bytes_of(moved.sk) == sk);
        std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES> derived{};
        REQUIRE(crypto_sign_ed25519_sk_to_pk(derived.data(), moved.sk.data()) == 0);
        CHECK(derived == pk);
    }
}

// ---------------------------------------------------------------------------
// Handshake identity
// ---------------------------------------------------------------------------

static_assert(kMoveOnlyNoThrow<nocturne::handshake::Ed25519KeyPair>);
// A handshake keeps its own copy of the identity (NKX-AUD-030-R2): an lvalue
// identity is copied, an rvalue one is moved in.
static_assert(std::is_constructible_v<nocturne::handshake::InitiatorHandshake,
                                      const nocturne::handshake::Ed25519KeyPair&,
                                      const nocturne::handshake::IdentityPk&>);
static_assert(std::is_constructible_v<nocturne::handshake::InitiatorHandshake,
                                      nocturne::handshake::Ed25519KeyPair&&,
                                      const nocturne::handshake::IdentityPk&>);
static_assert(std::is_constructible_v<nocturne::handshake::ResponderHandshake,
                                      nocturne::handshake::Ed25519KeyPair&&,
                                      const nocturne::handshake::IdentityPk&>);
// Session keys are handed out as Secrets: `auto k = hs.tx_key();` does not
// compile, so a copy into a plain buffer must be spelled out.
static_assert(std::is_same_v<decltype(std::declval<const nocturne::handshake::InitiatorHandshake&>().tx_key()),
                             const nocturne::Secret<crypto_aead_xchacha20poly1305_ietf_KEYBYTES>&>);
static_assert(std::is_same_v<decltype(std::declval<const nocturne::handshake::ResponderHandshake&>().rx_key()),
                             const nocturne::Secret<crypto_aead_xchacha20poly1305_ietf_KEYBYTES>&>);

TEST_CASE("Handshake identity: a move wipes the source's secret key", "[secret][handshake]") {
    init_sodium();
    auto kp = nocturne::handshake::generate_identity_ed25519();
    const Bytes sk = bytes_of(kp.sk);
    nocturne::handshake::Ed25519KeyPair moved{std::move(kp)};
    CHECK(all_zero(kp.sk));
    CHECK(bytes_of(moved.sk) == sk);
}

TEST_CASE("Handshake: copies an lvalue identity and leaves it intact; moves an rvalue one in",
          "[secret][handshake]") {
    init_sodium();
    using namespace nocturne::handshake;
    const Ed25519KeyPair i = generate_identity_ed25519();
    const Ed25519KeyPair r = generate_identity_ed25519();
    const Bytes i_sk = bytes_of(i.sk);
    const Bytes r_sk = bytes_of(r.sk);
    {
        InitiatorHandshake initiator(i, r.pk);
        ResponderHandshake responder(r, i.pk);
        responder.finalize(initiator.process_hello2(responder.process_hello1(initiator.create_hello1())));
        REQUIRE(initiator.is_complete());
        REQUIRE(responder.is_complete());
        CHECK(initiator.tx_key() == responder.rx_key());
    }
    // Neither signing nor destroying the handshakes touches the identities.
    CHECK(bytes_of(i.sk) == i_sk);
    CHECK(bytes_of(r.sk) == r_sk);

    auto spare = generate_identity_ed25519();
    const InitiatorHandshake taken(std::move(spare), r.pk);
    CHECK(all_zero(spare.sk));  // handed over, not copied
}

// ---------------------------------------------------------------------------
// Double Ratchet
// ---------------------------------------------------------------------------

static_assert(kMoveOnlyNoThrow<nocturne::RatchetKeyPair>);
static_assert(kMoveOnlyNoThrow<nocturne::SkippedMessageKey>);
static_assert(kMoveOnlyNoThrow<nocturne::RatchetState>);
static_assert(kMoveOnlyNoThrow<nocturne::DoubleRatchet>);
// A responder session takes its ratchet key pair over. An lvalue key pair,
// whose secret key would have to be copied, does not compile
// (NKX-AUD-030-R1).
static_assert(std::is_invocable_v<decltype(&nocturne::DoubleRatchet::responder),
                                  const nocturne::DoubleRatchet::SharedSecret&,
                                  nocturne::RatchetKeyPair&&>);
static_assert(!std::is_invocable_v<decltype(&nocturne::DoubleRatchet::responder),
                                   const nocturne::DoubleRatchet::SharedSecret&,
                                   nocturne::RatchetKeyPair&>);
static_assert(!std::is_invocable_v<decltype(&nocturne::DoubleRatchet::responder),
                                   const nocturne::DoubleRatchet::SharedSecret&,
                                   const nocturne::RatchetKeyPair&>);
static_assert(!std::is_invocable_v<decltype(&nocturne::RatchetSessionManager::create_responder_session),
                                   nocturne::RatchetSessionManager&,
                                   const nocturne::DoubleRatchet::SharedSecret&,
                                   nocturne::RatchetKeyPair&>);

TEST_CASE("RatchetKeyPair: a move wipes the source's secret key", "[secret][dr]") {
    init_sodium();
    auto kp = nocturne::DoubleRatchet::generate_keypair();
    const Bytes sk = bytes_of(kp.sk);
    nocturne::RatchetKeyPair moved{std::move(kp)};
    CHECK(all_zero(kp.sk));
    CHECK(bytes_of(moved.sk) == sk);
}

TEST_CASE("RatchetState: a move leaves a fresh state; clone() is a deep copy", "[secret][dr]") {
    init_sodium();
    nocturne::DoubleRatchet::SharedSecret secret{};
    randombytes_buf(secret.data(), secret.size());
    auto bob_kp = nocturne::DoubleRatchet::generate_keypair();
    auto alice = nocturne::DoubleRatchet::initiator(secret, bob_kp.pk);
    auto bob = nocturne::DoubleRatchet::responder(secret, std::move(bob_kp));
    const auto m0 = alice.encrypt_message(Bytes{0});
    const auto m1 = alice.encrypt_message(Bytes{1});
    REQUIRE(bob.decrypt_message(alice.encrypt_message(Bytes{2})) == Bytes{2});
    REQUIRE(bob.get_skipped_message_count() == 2);

    nocturne::RatchetState copy = bob.get_state().clone();
    CHECK(copy.root_key == bob.get_state().root_key);
    REQUIRE(copy.skipped_message_keys.size() == 2);
    CHECK(copy.skipped_message_keys[1].message_key == bob.get_state().skipped_message_keys[1].message_key);

    nocturne::RatchetState moved{std::move(copy)};
    // The source is now exactly a default-constructed state.
    CHECK_FALSE(copy.is_initialized);
    CHECK_FALSE(copy.has_send_chain);
    CHECK_FALSE(copy.has_recv_chain);
    CHECK_FALSE(copy.dh_remote_public_key.has_value());
    CHECK(all_zero(copy.dh_private_key));
    CHECK(all_zero(copy.root_key));
    CHECK(all_zero(copy.send_chain_key));
    CHECK(all_zero(copy.recv_chain_key));
    CHECK(copy.skipped_message_keys.empty());
    CHECK(copy.send_message_count == 0);
    CHECK(copy.recv_message_count == 0);
    CHECK(copy.prev_send_count == 0);

    // What moved is the whole session: restore it and keep going.
    nocturne::DoubleRatchet restored{std::move(moved)};
    CHECK_FALSE(moved.is_initialized);
    CHECK(restored.serialize_state() == bob.serialize_state());
    CHECK(restored.decrypt_message(m1) == Bytes{1});

    // set_state() takes the state over as well.
    nocturne::RatchetState next = restored.get_state().clone();
    bob.set_state(std::move(next));
    CHECK_FALSE(next.is_initialized);
    CHECK(bob.serialize_state() == restored.serialize_state());
    CHECK(bob.decrypt_message(m0) == Bytes{0});
}

// ---------------------------------------------------------------------------
// PQC key pairs and the PQC signer configuration
// ---------------------------------------------------------------------------

static_assert(kMoveOnlyNoThrow<nocturne::pqc::KEMKeyPair>);
static_assert(kMoveOnlyNoThrow<nocturne::pqc::SigKeyPair>);
static_assert(kMoveOnlyNoThrow<nocturne::pqc::KEMSharedSecret>);
static_assert(kMoveOnlyNoThrow<nocturne::PqcSignerConfig>);

TEST_CASE("KEMKeyPair / SigKeyPair: moves hand the secret over and leave none behind",
          "[secret][pqc]") {
    nocturne::pqc::KEMKeyPair a;
    a.public_key = {1, 2, 3};
    a.secret_key = {4, 5, 6, 7};
    const std::uint8_t* const storage = a.secret_key.data();
    nocturne::pqc::KEMKeyPair b{std::move(a)};
    CHECK(a.secret_key.empty());
    CHECK(b.secret_key.data() == storage);  // handed over, not copied
    CHECK(b.secret_key == Bytes{4, 5, 6, 7});

    nocturne::pqc::KEMKeyPair c;
    c.secret_key = {9, 9};
    c = std::move(b);  // c's old key is wiped before std::vector frees it
    CHECK(b.secret_key.empty());
    CHECK(c.secret_key.data() == storage);
    CHECK(c.public_key == Bytes{1, 2, 3});

    nocturne::pqc::SigKeyPair s;
    s.secret_key = {8, 8, 8};
    const std::uint8_t* const sig_storage = s.secret_key.data();
    nocturne::pqc::SigKeyPair t;
    t.secret_key = {1};
    t = std::move(s);
    CHECK(s.secret_key.empty());
    CHECK(t.secret_key.data() == sig_storage);
    nocturne::pqc::SigKeyPair u{std::move(t)};
    CHECK(t.secret_key.empty());
    CHECK(u.secret_key == Bytes{8, 8, 8});

    // Growth relocates the key pairs by move.
    std::vector<nocturne::pqc::KEMKeyPair> pairs;
    for (std::uint8_t i = 0; i < 20; ++i) {
        pairs.emplace_back();
        pairs.back().secret_key = {i, i};
    }
    for (std::uint8_t i = 0; i < 20; ++i) {
        CHECK(pairs[i].secret_key == Bytes{i, i});
    }
}

TEST_CASE("KEMSharedSecret: a move hands the secret over and wipes the source", "[secret][pqc]") {
    // NKX-AUD-030-R7: the defaulted moves copied the array and left the
    // shared secret in the source until the source's destructor ran.
    init_sodium();
    using nocturne::pqc::KEMSharedSecret;
    using nocturne::pqc::KEMType;
    KEMSharedSecret a;
    randombytes_buf(a.secret.data(), a.secret.size());
    a.type = KEMType::HYBRID_X25519_MLKEM1024;
    const Bytes before = bytes_of(a.secret);
    REQUIRE_FALSE(all_zero(a.secret));

    KEMSharedSecret b{std::move(a)};
    CHECK(all_zero(a.secret));
    CHECK(bytes_of(b.secret) == before);
    CHECK(b.type == KEMType::HYBRID_X25519_MLKEM1024);

    KEMSharedSecret c;
    randombytes_buf(c.secret.data(), c.secret.size());
    c = std::move(b);  // c's old secret is overwritten in place
    CHECK(all_zero(b.secret));
    CHECK(bytes_of(c.secret) == before);
    CHECK(c.type == KEMType::HYBRID_X25519_MLKEM1024);
}

TEST_CASE("PqcSignerConfig: adopts the secret key buffer and is move-only", "[secret][packet]") {
    Bytes sk(64, 0x5A);
    const std::uint8_t* const storage = sk.data();
    nocturne::PqcSignerConfig cfg{nocturne::pqc::SigType::CLASSIC_ED25519, std::move(sk), {}};
    CHECK(cfg.secret_key.data() == storage);  // the caller's buffer itself, no copy

    nocturne::PqcSignerConfig moved{std::move(cfg)};
    CHECK(cfg.secret_key.empty());
    CHECK(moved.secret_key.data() == storage);

    const Bytes& for_backend = moved.secret_key.bytes();  // what SignatureScheme::sign takes
    CHECK(for_backend.data() == storage);
    CHECK(for_backend.size() == 64);
}
