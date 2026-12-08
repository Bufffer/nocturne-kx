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
// A secret reaches the primitives by reference, and never from a temporary.
static_assert(std::is_convertible_v<const nocturne::Secret<32>&, const Key32&>);
static_assert(!std::is_convertible_v<nocturne::Secret<32>&&, const Key32&>);
static_assert(std::is_convertible_v<const nocturne::Secret<32>&, nocturne::BytesView>);
static_assert(std::is_convertible_v<const nocturne::SecretBytes&, const Bytes&>);
static_assert(!std::is_convertible_v<nocturne::SecretBytes&&, const Bytes&>);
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
    const Key32& as_array = s;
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
    const Bytes& as_vector = c;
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
// The handshake refers to the caller's identity; a temporary one is refused.
static_assert(std::is_constructible_v<nocturne::handshake::InitiatorHandshake,
                                      const nocturne::handshake::Ed25519KeyPair&,
                                      const nocturne::handshake::IdentityPk&>);
static_assert(!std::is_constructible_v<nocturne::handshake::InitiatorHandshake,
                                       nocturne::handshake::Ed25519KeyPair&&,
                                       const nocturne::handshake::IdentityPk&>);
static_assert(!std::is_constructible_v<nocturne::handshake::ResponderHandshake,
                                       nocturne::handshake::Ed25519KeyPair&&,
                                       const nocturne::handshake::IdentityPk&>);

TEST_CASE("Handshake identity: a move wipes the source's secret key", "[secret][handshake]") {
    init_sodium();
    auto kp = nocturne::handshake::generate_identity_ed25519();
    const Bytes sk = bytes_of(kp.sk);
    nocturne::handshake::Ed25519KeyPair moved{std::move(kp)};
    CHECK(all_zero(kp.sk));
    CHECK(bytes_of(moved.sk) == sk);
}

TEST_CASE("Handshake: uses the caller's identity in place and leaves it intact",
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
    // Destroying the handshakes must not touch the identities they used.
    CHECK(bytes_of(i.sk) == i_sk);
    CHECK(bytes_of(r.sk) == r_sk);
}
