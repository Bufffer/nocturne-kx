// Handshake v2 (SIGMA-I style) tests: key agreement, identity binding,
// key confirmation, state machine and tamper resistance.

#include <catch2/catch_test_macros.hpp>

#include <sodium.h>

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

#include "handshake.hpp"

using namespace nocturne::handshake;

namespace {

void init_sodium() { REQUIRE(sodium_init() >= 0); }

struct Ids {
    Ed25519KeyPair i = generate_identity_ed25519();
    Ed25519KeyPair r = generate_identity_ed25519();
    Ed25519KeyPair e = generate_identity_ed25519();  // A third, also trusted identity.
};

template <typename Range>
bool all_zero(const Range& r) {
    return std::all_of(std::begin(r), std::end(r), [](std::uint8_t b) { return b == 0; });
}

/// Runs the three messages; returns normally only if both sides complete.
void run(InitiatorHandshake& I, ResponderHandshake& R) {
    R.finalize(I.process_hello2(R.process_hello1(I.create_hello1())));
    REQUIRE(I.is_complete());
    REQUIRE(R.is_complete());
    CHECK(I.tx_key() == R.rx_key());
    CHECK(I.rx_key() == R.tx_key());
}

/// Builds a handshake from an identity that dies when this returns. The
/// non-movable handshake is returned by guaranteed copy elision.
InitiatorHandshake make_initiator(const IdentityPk& responder_pk, IdentityPk& own_pk) {
    const Ed25519KeyPair id = generate_identity_ed25519();
    own_pk = id.pk;
    return InitiatorHandshake(id, responder_pk);
}

}  // namespace

static_assert(!std::is_copy_constructible_v<InitiatorHandshake>);
static_assert(!std::is_move_constructible_v<InitiatorHandshake>);
static_assert(!std::is_copy_constructible_v<ResponderHandshake>);
static_assert(!std::is_move_constructible_v<ResponderHandshake>);

TEST_CASE("handshake v2: both sides derive matching directional keys", "[handshake]") {
    init_sodium();
    const Ids ids;
    InitiatorHandshake I(ids.i, ids.r.pk, "app/1");
    ResponderHandshake R(ids.r, ids.i.pk, "app/1");

    const Hello2 h2 = R.process_hello1(I.create_hello1());
    const Hello3 h3 = I.process_hello2(h2);
    R.finalize(h3);

    REQUIRE(I.is_complete());
    REQUIRE(R.is_complete());
    CHECK(I.tx_key() == R.rx_key());
    CHECK(I.rx_key() == R.tx_key());
    CHECK(I.tx_key() != I.rx_key());
}

TEST_CASE("handshake v2: messages round-trip through the wire format", "[handshake]") {
    init_sodium();
    const Ids ids;
    InitiatorHandshake I(ids.i, ids.r.pk);
    ResponderHandshake R(ids.r, ids.i.pk);

    const Bytes w1 = serialize(I.create_hello1());
    const Bytes w2 = serialize(R.process_hello1(parse_hello1(w1)));
    const Bytes w3 = serialize(I.process_hello2(parse_hello2(w2)));
    R.finalize(parse_hello3(w3));

    CHECK(w1.size() == kHello1Size);
    CHECK(w2.size() == kHello2Size);
    CHECK(w3.size() == kHello3Size);
    CHECK(I.tx_key() == R.rx_key());
    CHECK_THROWS_AS(parse_hello2(Bytes(kHello2Size - 1)), std::runtime_error);
    CHECK_THROWS_AS(parse_hello3(Bytes(kHello3Size + 1)), std::runtime_error);
}

TEST_CASE("handshake v2: identity misbinding is rejected (NKX-AUD-009)",
          "[handshake][security]") {
    // I wants to talk to R, but R was told to expect E. In v1 the transcript
    // covered only the ephemerals, so E could put her own signature into
    // Hello3 and R would attribute I's session to E.
    init_sodium();
    const Ids ids;
    InitiatorHandshake I(ids.i, ids.r.pk);
    ResponderHandshake R(ids.r, ids.e.pk);

    const Hello1 h1 = I.create_hello1();
    const Hello2 h2 = R.process_hello1(h1);

    // R's signature names E as the initiator, so I refuses it.
    REQUIRE_THROWS_AS(I.process_hello2(h2), std::runtime_error);
    REQUIRE_FALSE(I.is_complete());
    REQUIRE_THROWS_AS(I.tx_key(), std::logic_error);

    // E can sign the transcript R computed, but she cannot produce the key
    // confirmation MAC: that needs the DH secret of I's ephemeral key.
    const Transcript th = compute_transcript_hash("", ids.e.pk, ids.r.pk, h1.eph_pk_i, h2.eph_pk_r);
    Hello3 forged{};
    forged.sig_i = detail::sign(detail::Role::Initiator, th, ids.e.sk);
    randombytes_buf(forged.mac_i.data(), forged.mac_i.size());
    REQUIRE_THROWS_AS(R.finalize(forged), std::runtime_error);
    REQUIRE_FALSE(R.is_complete());
    REQUIRE_THROWS_AS(R.rx_key(), std::logic_error);
}

TEST_CASE("handshake v2: a third party cannot finish the responder's half",
          "[handshake][security]") {
    // R correctly expects I. E (trusted elsewhere) intercepts Hello2 and
    // answers with her own signature and a guessed MAC.
    init_sodium();
    const Ids ids;
    InitiatorHandshake I(ids.i, ids.r.pk);
    ResponderHandshake R(ids.r, ids.i.pk);
    const Hello1 h1 = I.create_hello1();
    const Hello2 h2 = R.process_hello1(h1);

    const Transcript th = compute_transcript_hash("", ids.i.pk, ids.r.pk, h1.eph_pk_i, h2.eph_pk_r);
    Hello3 forged{};
    forged.sig_i = detail::sign(detail::Role::Initiator, th, ids.e.sk);
    REQUIRE_THROWS_AS(R.finalize(forged), std::runtime_error);
    REQUIRE_FALSE(R.is_complete());
}

TEST_CASE("handshake v2: every single-bit flip of Hello2 or Hello3 is rejected",
          "[handshake][security]") {
    init_sodium();
    const Ids ids;

    for (std::size_t bit = 0; bit < kHello2Size * 8; ++bit) {
        CAPTURE(bit);
        InitiatorHandshake I(ids.i, ids.r.pk);
        ResponderHandshake R(ids.r, ids.i.pk);
        Bytes w2 = serialize(R.process_hello1(I.create_hello1()));
        w2[bit / 8] ^= static_cast<std::uint8_t>(1u << (bit % 8));
        REQUIRE_THROWS(I.process_hello2(parse_hello2(w2)));
        REQUIRE_FALSE(I.is_complete());
    }

    for (std::size_t bit = 0; bit < kHello3Size * 8; ++bit) {
        CAPTURE(bit);
        InitiatorHandshake I(ids.i, ids.r.pk);
        ResponderHandshake R(ids.r, ids.i.pk);
        const Hello2 h2 = R.process_hello1(I.create_hello1());
        Bytes w3 = serialize(I.process_hello2(h2));
        w3[bit / 8] ^= static_cast<std::uint8_t>(1u << (bit % 8));
        REQUIRE_THROWS(R.finalize(parse_hello3(w3)));
        REQUIRE_FALSE(R.is_complete());
    }
}

TEST_CASE("handshake v2: mismatched prologues do not agree", "[handshake][security]") {
    init_sodium();
    const Ids ids;
    InitiatorHandshake I(ids.i, ids.r.pk, "service-A");
    ResponderHandshake R(ids.r, ids.i.pk, "service-B");
    const Hello2 h2 = R.process_hello1(I.create_hello1());
    REQUIRE_THROWS_AS(I.process_hello2(h2), std::runtime_error);
}

TEST_CASE("handshake v2: keys are unavailable before completion and steps run once",
          "[handshake]") {
    init_sodium();
    const Ids ids;
    InitiatorHandshake I(ids.i, ids.r.pk);
    ResponderHandshake R(ids.r, ids.i.pk);

    CHECK_THROWS_AS(I.tx_key(), std::logic_error);
    CHECK_THROWS_AS(R.finalize(Hello3{}), std::logic_error);  // Before Hello1.

    const Hello2 h2 = R.process_hello1(I.create_hello1());
    CHECK_THROWS_AS(R.tx_key(), std::logic_error);             // Initiator not verified yet.
    CHECK_THROWS_AS(R.process_hello1(I.create_hello1()), std::logic_error);

    const Hello3 h3 = I.process_hello2(h2);
    CHECK_THROWS_AS(I.process_hello2(h2), std::logic_error);
    R.finalize(h3);
    CHECK_THROWS_AS(R.finalize(h3), std::logic_error);
    CHECK(I.tx_key() == R.rx_key());
}

TEST_CASE("handshake v2: a failed step poisons the handshake", "[handshake][security]") {
    init_sodium();
    const Ids ids;
    InitiatorHandshake I(ids.i, ids.r.pk);
    ResponderHandshake R(ids.r, ids.i.pk);
    const Hello2 h2 = R.process_hello1(I.create_hello1());
    const Hello3 good = I.process_hello2(h2);

    Hello3 bad = good;
    bad.mac_i[0] ^= 0x01;
    REQUIRE_THROWS_AS(R.finalize(bad), std::runtime_error);
    // The genuine Hello3 is not accepted afterwards: no retries against one object.
    REQUIRE_THROWS_AS(R.finalize(good), std::logic_error);
    REQUIRE_FALSE(R.is_complete());
}

TEST_CASE("handshake v2: the caller's identity may move, reallocate or die mid-handshake",
          "[handshake][security]") {
    // NKX-AUD-030-R2: the handshakes held a reference to the caller's
    // identity. A move zeroes the source's secret key, so moving the identity
    // away while a handshake was pending made it sign with an all-zero key
    // (the peer refused the signature after the local side had reported
    // completion), and a reallocating container or a returned handshake left
    // the reference dangling. Each handshake now keeps its own copy.
    init_sodium();

    SECTION("the initiator's identity is moved away after Hello1") {
        Ed25519KeyPair id_i = generate_identity_ed25519();
        const Ed25519KeyPair id_r = generate_identity_ed25519();
        InitiatorHandshake I(id_i, id_r.pk);
        ResponderHandshake R(id_r, id_i.pk);
        const Hello2 h2 = R.process_hello1(I.create_hello1());

        std::vector<Ed25519KeyPair> stored;
        stored.push_back(std::move(id_i));
        REQUIRE(all_zero(id_i.sk));

        R.finalize(I.process_hello2(h2));
        REQUIRE(I.is_complete());
        REQUIRE(R.is_complete());
        CHECK(I.tx_key() == R.rx_key());
    }
    SECTION("the responder's identity is moved away before Hello1 arrives") {
        const Ed25519KeyPair id_i = generate_identity_ed25519();
        Ed25519KeyPair id_r = generate_identity_ed25519();
        InitiatorHandshake I(id_i, id_r.pk);
        ResponderHandshake R(id_r, id_i.pk);

        const Ed25519KeyPair moved = std::move(id_r);
        REQUIRE(all_zero(id_r.sk));
        run(I, R);
    }
    SECTION("the identities live in a std::vector that reallocates") {
        std::vector<Ed25519KeyPair> ids;
        ids.push_back(generate_identity_ed25519());
        ids.push_back(generate_identity_ed25519());
        InitiatorHandshake I(ids[0], ids[1].pk);
        ResponderHandshake R(ids[1], ids[0].pk);

        // New storage is allocated before the old is freed, so the address
        // changes on the first reallocation.
        const Ed25519KeyPair* const before = ids.data();
        while (ids.data() == before) ids.push_back(generate_identity_ed25519());
        run(I, R);
    }
    SECTION("a handshake outlives the identity it was built from") {
        const Ed25519KeyPair id_r = generate_identity_ed25519();
        IdentityPk pk_i{};
        InitiatorHandshake I = make_initiator(id_r.pk, pk_i);
        ResponderHandshake R(id_r, pk_i);
        run(I, R);
    }
    SECTION("an identity handed over as an rvalue is moved in, not copied") {
        Ed25519KeyPair id_i = generate_identity_ed25519();
        Ed25519KeyPair id_r = generate_identity_ed25519();
        const IdentityPk pk_i = id_i.pk;
        const IdentityPk pk_r = id_r.pk;
        InitiatorHandshake I(std::move(id_i), pk_r);
        ResponderHandshake R(std::move(id_r), pk_i);
        CHECK(all_zero(id_i.sk));
        CHECK(all_zero(id_r.sk));
        run(I, R);
    }
}

TEST_CASE("handshake v2: an identity that cannot sign is refused at construction",
          "[handshake][security]") {
    init_sodium();
    const Ids ids;

    Ed25519KeyPair spent = generate_identity_ed25519();
    const Ed25519KeyPair taken = std::move(spent);  // spent.sk is now all zero
    CHECK_THROWS_AS(InitiatorHandshake(spent, ids.r.pk), std::invalid_argument);
    CHECK_THROWS_AS(ResponderHandshake(spent, ids.i.pk), std::invalid_argument);
    CHECK_THROWS_AS(InitiatorHandshake(Ed25519KeyPair{}, ids.r.pk), std::invalid_argument);

    // A secret key whose embedded public half is another identity's.
    const Ed25519KeyPair mixed{ids.e.pk, taken.sk.clone()};
    CHECK_THROWS_AS(InitiatorHandshake(mixed, ids.r.pk), std::invalid_argument);
    CHECK_THROWS_AS(ResponderHandshake(mixed, ids.i.pk), std::invalid_argument);

    // The intact identity is accepted.
    InitiatorHandshake I(taken, ids.r.pk);
    CHECK_FALSE(I.is_complete());
}
