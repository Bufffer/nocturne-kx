// Frame codec and Session reliability layer (NKX-AUD-014).
//
// transport.hpp is header-only and these tests open no socket, so they run
// in every build, TLS or not:
//   1. parse_frame rejects every length that runs past the frame, with
//      checks that cannot wrap a 32-bit size_t; serialize_frame refuses a
//      frame without the payload its type requires.

#include <catch2/catch_test_macros.hpp>

#include "transport.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>

using nocturne::transport::Bytes;
using nocturne::transport::Frame;
using nocturne::transport::FrameType;
using nocturne::transport::parse_frame;
using nocturne::transport::serialize_frame;
using nocturne::transport::write_u32;
using nocturne::transport::write_u64;

namespace {

// The 14-byte frame header: type, flags, session id, sequence number.
Bytes frame_header(FrameType type, uint64_t seq = 1) {
    Bytes b{static_cast<uint8_t>(type), 0};
    write_u32(b, /*session_id=*/7);
    write_u64(b, seq);
    return b;
}

// A DATA frame whose length fields claim @p aad_n and @p ct_n bytes,
// followed by @p body_size bytes of body.
Bytes data_frame_claiming(uint32_t aad_n, uint32_t ct_n, std::size_t body_size) {
    Bytes b = frame_header(FrameType::DATA);
    write_u32(b, aad_n);
    write_u32(b, ct_n);
    b.resize(b.size() + body_size, 0x5A);
    return b;
}

// A frame of @p type with no payload set.
Frame bare_frame(FrameType type) {
    Frame f{};
    f.header = {static_cast<uint8_t>(type), 0, /*session_id=*/7, /*seq=*/1};
    return f;
}

} // namespace

TEST_CASE("parse_frame rejects DATA lengths that run past the frame",
          "[transport][codec]") {
    // 0xFFFFFFFF + 2 is 1 in a 32-bit size_t: the old summed check let these
    // through there, and assign() then read far past the buffer.
    CHECK_THROWS_AS(parse_frame(data_frame_claiming(0xFFFFFFFFu, 2, 1)), std::runtime_error);
    CHECK_THROWS_AS(parse_frame(data_frame_claiming(2, 0xFFFFFFFFu, 1)), std::runtime_error);
    CHECK_THROWS_AS(parse_frame(data_frame_claiming(0xFFFFFFFFu, 0xFFFFFFFFu, 16)), std::runtime_error);
    CHECK_THROWS_AS(parse_frame(data_frame_claiming(0xFFFFFFFFu, 0, 16)), std::runtime_error);
    CHECK_THROWS_AS(parse_frame(data_frame_claiming(0, 0xFFFFFFFFu, 16)), std::runtime_error);
    // One byte short of what the lengths claim.
    CHECK_THROWS_AS(parse_frame(data_frame_claiming(3, 4, 6)), std::runtime_error);
    // The length fields themselves cut short.
    Bytes cut = frame_header(FrameType::DATA);
    cut.resize(cut.size() + 7);
    CHECK_THROWS_AS(parse_frame(cut), std::runtime_error);
}

TEST_CASE("parse_frame accepts DATA lengths that exactly fill the frame",
          "[transport][codec]") {
    const Frame f = parse_frame(data_frame_claiming(3, 4, 7));
    REQUIRE(f.data.has_value());
    CHECK(f.data->aad == Bytes(3, 0x5A));
    CHECK(f.data->ciphertext == Bytes(4, 0x5A));

    const Frame empty = parse_frame(data_frame_claiming(0, 0, 0));
    REQUIRE(empty.data.has_value());
    CHECK(empty.data->aad.empty());
    CHECK(empty.data->ciphertext.empty());

    // One byte more than the lengths claim is refused as well.
    CHECK_THROWS_AS(parse_frame(data_frame_claiming(3, 4, 8)), std::runtime_error);
}

TEST_CASE("parse_frame rejects a NEGOTIATE length that runs past the frame",
          "[transport][codec]") {
    // The length field ends at offset 18; 18 + 0xFFFFFFF2 is 4 in a 32-bit
    // size_t, which the old off + n check let through.
    for (const uint32_t n : {0xFFFFFFFFu, 0xFFFFFFF2u, 5u}) {
        Bytes b = frame_header(FrameType::NEGOTIATE);
        write_u32(b, n);
        b.resize(b.size() + 4, 0x01);
        CHECK_THROWS_AS(parse_frame(b), std::runtime_error);
    }
}

TEST_CASE("serialize_frame refuses a NEGOTIATE frame without its payload",
          "[transport][codec]") {
    CHECK_THROWS_AS(serialize_frame(bare_frame(FrameType::NEGOTIATE)), std::invalid_argument);
}

TEST_CASE("serialize_frame refuses DATA, ACK and NAK frames without their payload",
          "[transport][codec]") {
    CHECK_THROWS_AS(serialize_frame(bare_frame(FrameType::DATA)), std::invalid_argument);
    CHECK_THROWS_AS(serialize_frame(bare_frame(FrameType::ACK)), std::invalid_argument);
    CHECK_THROWS_AS(serialize_frame(bare_frame(FrameType::NAK)), std::invalid_argument);
    // CLOSE has no payload: the header alone is the whole frame.
    CHECK(serialize_frame(bare_frame(FrameType::CLOSE)).size() == 14);
}
