/// @file fuzz_handshake.cpp
/// @brief libFuzzer harness: handshake v2 (src/handshake.hpp).
///
/// Every input is used three ways:
///   1. Parsers. parse_hello1/2/3 get the whole input. Each must accept
///      exactly its message size (throwing std::runtime_error otherwise),
///      and an accepted message must serialize back to the input.
///   2. Arbitrary messages. A ResponderHandshake gets bytes [0, 32) as
///      Hello1 and then bytes [32, 128) as Hello3. An InitiatorHandshake
///      gets bytes [0, 128) as Hello2. Bytes past the end of the input read
///      as zero. A valid reply needs the peer's signing key, so each of these
///      handshakes must fail. The failed object must refuse further messages
///      and must never expose session keys.
///   3. Tampering. An honest handshake runs while bytes [0, 256) are XORed
///      onto Hello1 || Hello2 || Hello3 in transit. It must complete, with
///      both sides holding the same directional keys, exactly when those
///      256 bytes are all zero. An altered Hello1 or Hello2 must also stop
///      the initiator.

#include "fuzz_common.hpp"

#include "handshake.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <sodium.h>

namespace {

namespace hs = nocturne::handshake;
using nocturne::fuzz::check;
using nocturne::fuzz::fail;
using nocturne::fuzz::Input;

constexpr const char* kPrologue = "nocturne-fuzz";
constexpr std::size_t kMaskSize = hs::kHello1Size + hs::kHello2Size + hs::kHello3Size;

/// Fixed, deterministic test identities: public by construction, so there
/// is nothing secret to wipe.
struct Identities {
    hs::Ed25519KeyPair initiator;
    hs::Ed25519KeyPair responder;
};

const Identities& identities() {
    static const Identities ids = [] {
        if (sodium_init() < 0) {
            fail("sodium_init failed");
        }
        Identities v{};
        std::array<std::uint8_t, crypto_sign_SEEDBYTES> seed{};
        seed.fill(0x11);
        crypto_sign_seed_keypair(v.initiator.pk.data(), v.initiator.sk.data(), seed.data());
        seed.fill(0x22);
        crypto_sign_seed_keypair(v.responder.pk.data(), v.responder.sk.data(), seed.data());
        return v;
    }();
    return ids;
}

/// Bytes [offset, offset + n) of the input; positions past its end read as zero.
hs::Bytes slice(const std::uint8_t* data, std::size_t size, std::size_t offset, std::size_t n) {
    hs::Bytes out(n, 0);
    if (offset < size) {
        std::memcpy(out.data(), data + offset, std::min(n, size - offset));
    }
    return out;
}

template <typename Message, typename Parse>
void check_parser(const hs::Bytes& in, std::size_t message_size, Parse parse, const char* invariant) {
    std::optional<Message> message;
    try {
        message.emplace(parse(in));
    } catch (const std::runtime_error&) {
        // Refused; checked below.
    }
    check(message.has_value() == (in.size() == message_size), invariant);
    if (message) {
        check(hs::serialize(*message) == in, "an accepted handshake message must serialize back");
    }
}

bool same_key(const hs::SessionKey& a, const hs::SessionKey& b) {
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

template <typename Handshake>
void check_no_keys(const Handshake& handshake) {
    check(!handshake.is_complete(), "a failed or unfinished handshake must not report completion");
    bool tx_refused = false;
    bool rx_refused = false;
    try {
        (void)handshake.tx_key();
    } catch (const std::logic_error&) {
        tx_refused = true;
    }
    try {
        (void)handshake.rx_key();
    } catch (const std::logic_error&) {
        rx_refused = true;
    }
    check(tx_refused && rx_refused, "session keys must stay unavailable until completion");
}

void responder_with_arbitrary_messages(const std::uint8_t* data, std::size_t size) {
    const Identities& ids = identities();
    hs::ResponderHandshake responder{ids.responder, ids.initiator.pk, kPrologue};
    try {
        (void)responder.process_hello1(hs::parse_hello1(slice(data, size, 0, hs::kHello1Size)));
        check_no_keys(responder);
        responder.finalize(hs::parse_hello3(slice(data, size, hs::kHello1Size, hs::kHello3Size)));
    } catch (const std::runtime_error&) {
        // Expected: a low-order ephemeral in Hello1, or a Hello3 that does
        // not verify. Either way the object is dead.
        check_no_keys(responder);
        bool refused = false;
        try {
            responder.finalize(hs::Hello3{});
        } catch (const std::logic_error&) {
            refused = true;
        }
        check(refused, "a failed responder must refuse further messages");
        return;
    }
    fail("an arbitrary Hello3 completed the responder's handshake");
}

void initiator_with_arbitrary_hello2(const std::uint8_t* data, std::size_t size) {
    const Identities& ids = identities();
    hs::InitiatorHandshake initiator{ids.initiator, ids.responder.pk, kPrologue};
    (void)initiator.create_hello1();
    try {
        (void)initiator.process_hello2(hs::parse_hello2(slice(data, size, 0, hs::kHello2Size)));
    } catch (const std::runtime_error&) {
        check_no_keys(initiator);
        bool refused = false;
        try {
            (void)initiator.process_hello2(hs::Hello2{});
        } catch (const std::logic_error&) {
            refused = true;
        }
        check(refused, "a failed initiator must refuse further messages");
        return;
    }
    fail("an arbitrary Hello2 completed the initiator's handshake");
}

void tampered_honest_handshake(const std::uint8_t* data, std::size_t size) {
    const Identities& ids  = identities();
    const hs::Bytes   mask = slice(data, size, 0, kMaskSize);
    const auto nonzero     = [](std::uint8_t b) { return b != 0; };
    const bool tampered    = std::any_of(mask.begin(), mask.end(), nonzero);
    // Altered before the initiator's last step, i.e. in Hello1 or Hello2.
    const bool initiator_saw_it =
        std::any_of(mask.begin(), mask.begin() + hs::kHello1Size + hs::kHello2Size, nonzero);

    // XOR the mask slice that starts at `offset` onto one message's wire bytes.
    const auto in_transit = [&mask](hs::Bytes wire, std::size_t offset) {
        for (std::size_t i = 0; i < wire.size(); ++i) {
            wire[i] ^= mask[offset + i];
        }
        return wire;
    };

    hs::InitiatorHandshake initiator{ids.initiator, ids.responder.pk, kPrologue};
    hs::ResponderHandshake responder{ids.responder, ids.initiator.pk, kPrologue};
    try {
        const hs::Bytes w1 = in_transit(hs::serialize(initiator.create_hello1()), 0);
        const hs::Bytes w2 = in_transit(hs::serialize(responder.process_hello1(hs::parse_hello1(w1))),
                                        hs::kHello1Size);
        const hs::Bytes w3 = in_transit(hs::serialize(initiator.process_hello2(hs::parse_hello2(w2))),
                                        hs::kHello1Size + hs::kHello2Size);
        responder.finalize(hs::parse_hello3(w3));
    } catch (const std::runtime_error&) {
        check(tampered, "an untampered handshake must complete");
        check_no_keys(responder);
        // An initiator may finish while Hello3 is altered after it was sent,
        // but never after an altered Hello1 or Hello2.
        if (initiator_saw_it) {
            check_no_keys(initiator);
        }
        return;
    }
    check(!tampered, "a handshake completed although its messages were altered in transit");
    check(initiator.is_complete() && responder.is_complete(), "both sides must complete");
    check(same_key(initiator.tx_key(), responder.rx_key()) &&
              same_key(initiator.rx_key(), responder.tx_key()),
          "both sides must derive the same directional keys");
    check(!same_key(initiator.tx_key(), initiator.rx_key()),
          "the two directions must use different keys");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const hs::Bytes in(data, data + size);
    check_parser<hs::Hello1>(in, hs::kHello1Size, hs::parse_hello1,
                             "parse_hello1 must accept exactly 32-byte messages");
    check_parser<hs::Hello2>(in, hs::kHello2Size, hs::parse_hello2,
                             "parse_hello2 must accept exactly 128-byte messages");
    check_parser<hs::Hello3>(in, hs::kHello3Size, hs::parse_hello3,
                             "parse_hello3 must accept exactly 96-byte messages");

    responder_with_arbitrary_messages(data, size);
    initiator_with_arbitrary_hello2(data, size);
    tampered_honest_handshake(data, size);
    return 0;
}

std::vector<Input> nocturne::fuzz::seeds() {
    const Identities& ids = identities();
    std::vector<Input> seeds;

    // Empty: the honest handshake runs untouched and must complete.
    seeds.emplace_back();

    // A real Hello1 followed by a forged Hello3.
    hs::InitiatorHandshake initiator{ids.initiator, ids.responder.pk, kPrologue};
    Input real = hs::serialize(initiator.create_hello1());
    real.resize(hs::kHello1Size + hs::kHello3Size, 0x5A);
    seeds.push_back(std::move(real));

    // A genuine Hello2, signed for a different initiator ephemeral.
    hs::ResponderHandshake responder{ids.responder, ids.initiator.pk, kPrologue};
    seeds.push_back(hs::serialize(responder.process_hello1(initiator.create_hello1())));

    seeds.emplace_back(hs::kHello1Size, 0x00);  // low-order (all-zero) ephemeral
    seeds.emplace_back(hs::kHello3Size, 0xA5);
    seeds.emplace_back(hs::kHello2Size + 1, 0x01);

    // One flipped bit in each field of the honest handshake: eph_pk_i;
    // eph_pk_r, sig_r, mac_r; sig_i, mac_i.
    constexpr std::size_t kHello2At = hs::kHello1Size;
    constexpr std::size_t kHello3At = hs::kHello1Size + hs::kHello2Size;
    for (const std::size_t byte_at : {std::size_t{0}, kHello2At, kHello2At + 32 + 8,
                                      kHello2At + 32 + 64 + 8, kHello3At + 8,
                                      kHello3At + 64 + 8}) {
        Input mask(kMaskSize, 0x00);
        mask[byte_at] = 0x01;
        seeds.push_back(std::move(mask));
    }
    return seeds;
}
