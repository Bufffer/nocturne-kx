// Handshake v2 (SIGMA-I style) tests: key agreement, identity binding,
// key confirmation, state machine and tamper resistance.

#include <catch2/catch_test_macros.hpp>

#include <sodium.h>

#include <stdexcept>
#include <type_traits>

#include "handshake.hpp"

using namespace nocturne::handshake;

namespace {

void init_sodium() { REQUIRE(sodium_init() >= 0); }

struct Ids {
    Ed25519KeyPair i = generate_identity_ed25519();
    Ed25519KeyPair r = generate_identity_ed25519();
    Ed25519KeyPair e = generate_identity_ed25519();  // A third, also trusted identity.
};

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
