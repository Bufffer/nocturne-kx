// Golden compatibility vectors for the packet wire format.
//
// Each vector is stored as bytes that an earlier build produced, so decrypt
// is checked against output it did not create in the same run (a fresh
// encrypt/decrypt round trip cannot catch a change made to both sides).
//
// v4 packet with FLAG_HAS_RATCHET (NKX-AUD-007). encrypt no longer accepts
// --ratchet, but decrypt keeps reading v4 packets that carry the flag until
// the next packet version. Made with the CLI at commit 1b70c23 (packet
// version 4):
//
//   nocturne-kx gen-receiver keys
//   printf 'golden v4 packet with --ratchet' >pt.txt
//   nocturne-kx encrypt --rx-pk keys/receiver_x25519_pk.bin --ratchet
//               --in pt.txt --out ratchet.pkt
//
// The receiver key pair is a TEST-ONLY key, generated for this vector and
// published here on purpose. Never use it for anything else.

#include <catch2/catch_test_macros.hpp>

#include "core/flags.hpp"
#include "core/types.hpp"
#include "protocol/messaging.hpp"
#include "protocol/packet.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <sodium.h>

using namespace nocturne;

namespace {

Bytes from_hex(std::string_view hex) {
    REQUIRE(hex.size() % 2 == 0);
    Bytes out(hex.size() / 2);
    std::size_t len = 0;
    REQUIRE(sodium_hex2bin(out.data(), out.size(), hex.data(), hex.size(),
                           nullptr, &len, nullptr) == 0);
    REQUIRE(len == out.size());
    return out;
}

template <std::size_t N>
std::array<std::uint8_t, N> array_from_hex(std::string_view hex) {
    const Bytes bytes = from_hex(hex);
    REQUIRE(bytes.size() == N);
    std::array<std::uint8_t, N> out{};
    std::ranges::copy(bytes, out.begin());
    return out;
}

// Test-only receiver key pair (X25519), see the file comment.
constexpr std::string_view kRatchetRxPk =
    "bcaf6e16dc4762bab640bd914148fa4f68ddd2a4cf35db2e0abf5b68de484451";
constexpr std::string_view kRatchetRxSk =
    "dd6a0c5d4668c47d95dcc5e12628c417a4f10220cb59c441afe5692f5f84a64a";

// One wire field per line (157 bytes).
constexpr std::string_view kRatchetPacket =
    "04"                                                                // version 4
    "02"                                                                // flags: HAS_RATCHET
    "00000000"                                                          // rotation_id 0
    "a8de69961c9abf377afb90be27edaf138cf780d6cc2dabf6c7d4749de884cc06"  // eph_pk
    "7ca995dcdff8b0001bdb204526b6dfbce2fbbca52f30e8fb"                  // nonce
    "095e8db426620600"                                                  // counter
    "5aacd48e2adff0bdedda5cfc5b4f80d9bbba2f2710734ee7eb3138369a66a54e"  // ratchet_pk
    "00000000"                                                          // aad_len 0
    "2f000000"                                                          // ciphertext_len 47
    "a8e81f6c5b8d3ba5d74cb9bc7484b115426b5269659cf52c352bc82f6771fa59"  // ciphertext
    "5863add3831a8c63bde5aec4e3829e";                                   //   and tag

// "golden v4 packet with --ratchet"
constexpr std::string_view kRatchetPlaintext =
    "676f6c64656e207634207061636b65742077697468202d2d72617463686574";

}  // namespace

TEST_CASE("golden v4: a packet made with --ratchet still decrypts",
          "[packet][golden][compat]") {
    REQUIRE(sodium_init() >= 0);
    const auto rx_pk = array_from_hex<crypto_kx_PUBLICKEYBYTES>(kRatchetRxPk);
    const auto rx_sk = array_from_hex<crypto_kx_SECRETKEYBYTES>(kRatchetRxSk);
    const Bytes packet = from_hex(kRatchetPacket);
    const Bytes plaintext = from_hex(kRatchetPlaintext);

    // The stored packet is what this test claims: version 4, carrying the
    // ratchet flag and its key, so the extra-DH path is the one exercised.
    const auto parsed = deserialize(packet);
    REQUIRE(parsed.has_value());
    CHECK(parsed->version == 0x04);
    CHECK((parsed->flags & FLAG_HAS_RATCHET) != 0);
    CHECK(parsed->ratchet_pk.has_value());

    // The stored packet is unsigned: anonymous senders are allowed for it.
    const auto decrypted = decrypt_packet(rx_pk, rx_sk, packet,
                                          DecryptOptions{.sender_policy = SenderPolicy::AllowAnonymous});
    REQUIRE(decrypted.has_value());
    CHECK(decrypted->plaintext.bytes() == plaintext);
}
