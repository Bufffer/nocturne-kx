// Frame codec and Session reliability layer (NKX-AUD-014).
//
// transport.hpp is header-only and these tests open no socket, so they run
// in every build, TLS or not:
//   1. parse_frame rejects every length that runs past the frame, with
//      checks that cannot wrap a 32-bit size_t; serialize_frame refuses a
//      frame without the payload its type requires, or with a length that
//      32 bits cannot carry, and serialized_size predicts its output.
//   2. Delivery follows the sequence check: a duplicate or a frame that
//      skips ahead is never delivered, and a NEGOTIATE does not rewind the
//      peer's sequence. A frame takes its number when it is sent, and ACK
//      and NAK frames stay outside the sequence and are never answered, so
//      no number is lost on the way (NKX014-R1, NKX014-R2).
//   3. The retry queue is bounded in frames, bytes and attempts, and the
//      frames it lets go of without an ACK are counted.

#include <catch2/catch_test_macros.hpp>

#include "transport.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

using nocturne::transport::AckPayload;
using nocturne::transport::Bytes;
using nocturne::transport::DataPayload;
using nocturne::transport::FeatureSet;
using nocturne::transport::Frame;
using nocturne::transport::FrameType;
using nocturne::transport::MemoryTransport;
using nocturne::transport::NakPayload;
using nocturne::transport::NegotiatePayload;
using nocturne::transport::Session;
using nocturne::transport::Verdict;
using nocturne::transport::parse_frame;
using nocturne::transport::serialize_frame;
using nocturne::transport::serialized_size;
using nocturne::transport::wire_length;
using nocturne::transport::write_u32;
using nocturne::transport::write_u64;
using namespace std::chrono_literals;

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
Frame bare_frame(FrameType type, uint64_t seq = 1) {
    Frame f{};
    f.header = {static_cast<uint8_t>(type), 0, /*session_id=*/7, seq};
    return f;
}

// Frames built by hand, so a test can replay or reorder sequence numbers.
Frame data_frame(uint64_t seq, Bytes ct) {
    Frame f = bare_frame(FrameType::DATA, seq);
    f.data = DataPayload{std::move(ct), {}};
    return f;
}

Frame negotiate_frame(uint64_t seq, FeatureSet features) {
    Frame f = bare_frame(FrameType::NEGOTIATE, seq);
    f.negotiate = NegotiatePayload{features};
    return f;
}

Frame ack_frame(uint64_t ack_seq) {
    Frame f = bare_frame(FrameType::ACK);
    f.ack = AckPayload{ack_seq};
    return f;
}

Frame nak_frame(uint64_t nak_seq) {
    Frame f = bare_frame(FrameType::NAK);
    f.nak = NakPayload{nak_seq};
    return f;
}

// Numbers @p f and hands it to the retry queue, the way a transport does
// when it sends it. Returns the frame as it went on the wire.
Bytes transmit(Session& s, const Frame& f) {
    Bytes wire = serialize_frame(f);
    s.stamp(wire);
    s.track_sent(wire);
    return wire;
}

uint64_t seq_of(const Bytes& wire) { return parse_frame(wire).header.seq; }

FeatureSet features_v(uint16_t version) {
    FeatureSet f{};
    f.version = version;
    return f;
}

// Two sessions joined by MemoryTransport. What b delivers is recorded.
struct Loopback {
    Session sa{1, FeatureSet{}};
    Session sb{2, FeatureSet{}};
    MemoryTransport ta{sa};
    MemoryTransport tb{sb};
    std::vector<Bytes> delivered_to_b;

    Loopback() {
        ta.set_peer(&tb);
        tb.set_peer(&ta);
        tb.set_on_data([this](const DataPayload& d) { delivered_to_b.push_back(d.ciphertext); });
    }
    Loopback(const Loopback&) = delete;  // the transports point at each other
    Loopback& operator=(const Loopback&) = delete;
};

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

TEST_CASE("serialized_size is the size serialize_frame produces",
          "[transport][codec]") {
    // TcpTlsTransport::send refuses an oversized frame from this size,
    // before serializing it (NKX014-R5).
    Session s(1, FeatureSet{});
    const Frame frames[] = {
        s.make_negotiate(),
        s.make_data({}, {}),
        s.make_data(Bytes(3, 0xA1), Bytes(70000, 0xC7)),
        s.make_ack(5),
        s.make_nak(5),
        s.make_close(),
    };
    for (const Frame& f : frames) {
        CHECK(serialized_size(f) == serialize_frame(f).size());
        const Bytes with_headroom = serialize_frame(f, 4);
        CHECK(with_headroom.size() == serialized_size(f) + 4);
        CHECK(with_headroom.capacity() == with_headroom.size());  // reserved exactly
    }
}

TEST_CASE("wire_length refuses a length that 32 bits cannot hold",
          "[transport][codec]") {
    constexpr uint32_t kMax32 = std::numeric_limits<uint32_t>::max();
    CHECK(wire_length(0) == 0);
    CHECK(wire_length(kMax32) == kMax32);
    if constexpr (sizeof(std::size_t) > sizeof(uint32_t)) {
        // serialize_frame used to cut such a DATA length to 32 bits, so the
        // length no longer matched the bytes after it. It now refuses the
        // frame with this error before allocating anything.
        CHECK_THROWS_AS(wire_length(std::size_t{kMax32} + 1), std::length_error);
    }
}

TEST_CASE("Session accepts only the next frame in sequence",
          "[transport][session]") {
    Session rx(2, FeatureSet{});

    const auto first = rx.on_receive(data_frame(1, Bytes{0xD1}));
    CHECK(first.accepted());
    REQUIRE(first.reply.has_value());
    CHECK(static_cast<FrameType>(first.reply->header.type) == FrameType::ACK);
    CHECK(first.reply->ack->ack_seq == 1);

    // A duplicate is re-ACKed, so the sender stops resending it, but it is
    // not accepted a second time.
    const auto dup = rx.on_receive(data_frame(1, Bytes{0xD1}));
    CHECK(dup.verdict == Verdict::Duplicate);
    CHECK_FALSE(dup.accepted());
    REQUIRE(dup.reply.has_value());
    CHECK(static_cast<FrameType>(dup.reply->header.type) == FrameType::ACK);
    CHECK(dup.reply->ack->ack_seq == 1);

    // A frame that skips ahead is not accepted; the reply NAKs the gap.
    const auto gap = rx.on_receive(data_frame(3, Bytes{0xD3}));
    CHECK(gap.verdict == Verdict::OutOfOrder);
    CHECK_FALSE(gap.accepted());
    REQUIRE(gap.reply.has_value());
    CHECK(static_cast<FrameType>(gap.reply->header.type) == FrameType::NAK);
    CHECK(gap.reply->nak->nak_seq == 2);

    CHECK(rx.on_receive(data_frame(2, Bytes{0xD2})).accepted());
    CHECK(rx.on_receive(data_frame(3, Bytes{0xD3})).accepted());  // resent, now in sequence

    // Control frames are sequenced too: a replayed CLOSE is a duplicate.
    CHECK(rx.on_receive(bare_frame(FrameType::CLOSE, 4)).accepted());
    CHECK(rx.on_receive(bare_frame(FrameType::CLOSE, 4)).verdict == Verdict::Duplicate);
}

TEST_CASE("Session never answers an ACK or a NAK, and they leave the peer sequence alone",
          "[transport][session]") {
    Session rx(2, FeatureSet{});
    // Whatever number they carry: 0 (what a Session sends now), the next
    // one, one far ahead. ACK and NAK frames used to be sequenced, so most
    // of these were refused and answered with an ACK or NAK of their own.
    for (const uint64_t seq : {uint64_t{0}, uint64_t{1}, uint64_t{7}}) {
        Frame ack = ack_frame(1);
        ack.header.seq = seq;
        Frame nak = nak_frame(1);
        nak.header.seq = seq;
        const auto a = rx.on_receive(ack);
        CHECK(a.accepted());
        CHECK_FALSE(a.reply.has_value());
        const auto n = rx.on_receive(nak);
        CHECK(n.accepted());
        CHECK_FALSE(n.reply.has_value());
    }
    // None of them used up the peer's first number.
    const auto first = rx.on_receive(data_frame(1, Bytes{0xD1}));
    CHECK(first.accepted());
    // The replies a Session sends take no number either.
    REQUIRE(first.reply.has_value());
    CHECK(first.reply->header.seq == 0);
    const auto gap = rx.on_receive(data_frame(3, Bytes{0xD3}));
    REQUIRE(gap.reply.has_value());
    CHECK(static_cast<FrameType>(gap.reply->header.type) == FrameType::NAK);
    CHECK(gap.reply->header.seq == 0);
}

TEST_CASE("A NEGOTIATE mid-session does not reset the peer sequence",
          "[transport][session]") {
    Session rx(2, FeatureSet{});
    REQUIRE(rx.on_receive(negotiate_frame(1, features_v(3))).accepted());
    CHECK(rx.negotiated().version == 3);
    REQUIRE(rx.on_receive(data_frame(2, Bytes{0xD1})).accepted());
    REQUIRE(rx.on_receive(data_frame(3, Bytes{0xD2})).accepted());
    REQUIRE(rx.on_receive(negotiate_frame(4, features_v(3))).accepted());

    // Any NEGOTIATE used to set the peer sequence back to 0, which made old
    // numbers new again: a replayed frame was taken as the next one.
    CHECK(rx.on_receive(data_frame(1, Bytes{0xD1})).verdict == Verdict::Duplicate);
    CHECK(rx.on_receive(data_frame(2, Bytes{0xD1})).verdict == Verdict::Duplicate);
    CHECK(rx.on_receive(data_frame(5, Bytes{0xD3})).accepted());

    // A replayed NEGOTIATE is a duplicate like any frame and changes nothing.
    CHECK(rx.on_receive(negotiate_frame(1, features_v(9))).verdict == Verdict::Duplicate);
    CHECK(rx.negotiated().version == 3);
}

TEST_CASE("MemoryTransport does not deliver a duplicated DATA frame twice",
          "[transport][session]") {
    Loopback lb;
    const uint64_t seq = lb.ta.send(lb.sa.make_data({}, Bytes{0xD1}));
    REQUIRE(seq == 1);
    // The same frame again: a resend or a replay.
    const Bytes wire = serialize_frame(data_frame(seq, Bytes{0xD1}));
    lb.tb.receive(wire);
    lb.tb.receive(wire);
    CHECK(lb.delivered_to_b == std::vector<Bytes>{Bytes{0xD1}});
}

TEST_CASE("MemoryTransport does not deliver a DATA frame that skips ahead",
          "[transport][session]") {
    Loopback lb;
    const Bytes early = serialize_frame(data_frame(2, Bytes{0xD2}));
    lb.tb.receive(early);  // seq 1 has not arrived yet
    CHECK(lb.delivered_to_b.empty());

    lb.ta.send(lb.sa.make_data({}, Bytes{0xD1}));  // seq 1
    lb.tb.receive(early);                          // resent, now in sequence
    CHECK(lb.delivered_to_b == std::vector<Bytes>{Bytes{0xD1}, Bytes{0xD2}});
}

TEST_CASE("MemoryTransport: a NEGOTIATE mid-session does not reopen old sequence numbers",
          "[transport][session]") {
    Loopback lb;
    lb.ta.send(lb.sa.make_negotiate());                           // seq 1
    lb.ta.send(lb.sa.make_data({}, Bytes{0xD1}));                 // seq 2
    lb.ta.send(lb.sa.make_data({}, Bytes{0xD2}));                 // seq 3
    lb.ta.send(lb.sa.make_negotiate());                           // seq 4, mid-session
    lb.tb.receive(serialize_frame(data_frame(2, Bytes{0xD1})));  // replay of seq 2
    lb.ta.send(lb.sa.make_data({}, Bytes{0xD3}));                 // seq 5
    CHECK(lb.delivered_to_b == std::vector<Bytes>{Bytes{0xD1}, Bytes{0xD2}, Bytes{0xD3}});
}

TEST_CASE("A frame takes its sequence number when it is sent, not when it is built",
          "[transport][session]") {
    // NKX014-R1: make_* used to take the number, so frames sent in another
    // order than they were built skipped ahead and were never delivered.
    Loopback lb;
    const Frame first = lb.sa.make_data({}, Bytes{0xD1});
    const Frame second = lb.sa.make_data({}, Bytes{0xD2});
    const Frame close = lb.sa.make_close();
    lb.ta.send(second);  // goes out first, so it is number 1
    lb.ta.send(first);
    lb.ta.send(close);
    CHECK(lb.delivered_to_b == std::vector<Bytes>{Bytes{0xD2}, Bytes{0xD1}});
    CHECK(lb.sa.pending_retries() == 0);  // both DATA frames were ACKed
    // Another frame from a is still in sequence after the CLOSE.
    lb.ta.send(lb.sa.make_data({}, Bytes{0xD3}));
    CHECK(lb.delivered_to_b.size() == 3);
}

TEST_CASE("MemoryTransport::send without a peer refuses the frame before it takes a number",
          "[transport][session]") {
    // NKX014-R1: such a frame used to be numbered and lost; a NEGOTIATE or
    // CLOSE is never resent, so the peer refused every later frame.
    Session sa(1, FeatureSet{});
    Session sb(2, FeatureSet{});
    MemoryTransport ta(sa);
    MemoryTransport tb(sb);
    std::vector<Bytes> delivered_to_b;
    tb.set_on_data([&](const DataPayload& d) { delivered_to_b.push_back(d.ciphertext); });

    CHECK_THROWS_AS(ta.send(sa.make_negotiate()), std::logic_error);
    CHECK_THROWS_AS(ta.send(sa.make_data({}, Bytes{0xD0})), std::logic_error);
    CHECK(sa.pending_retries() == 0);

    ta.set_peer(&tb);
    tb.set_peer(&ta);
    ta.send(sa.make_data({}, Bytes{0xD1}));
    CHECK(delivered_to_b == std::vector<Bytes>{Bytes{0xD1}});
    CHECK(sa.pending_retries() == 0);
    CHECK(sa.dropped_retries() == 0);
}

TEST_CASE("Session::stamp numbers DATA, NEGOTIATE and CLOSE frames in the order they go out",
          "[transport][session]") {
    Session s(1, FeatureSet{});
    Bytes close = serialize_frame(s.make_close());
    Bytes data = serialize_frame(s.make_data({}, Bytes{0xD1}));
    Bytes ack = serialize_frame(s.make_ack(9));
    Bytes nak = serialize_frame(s.make_nak(9));
    Bytes negotiate = serialize_frame(s.make_negotiate());
    CHECK(seq_of(data) == 0);  // built, not numbered yet

    CHECK(s.stamp(data) == 1);
    CHECK(seq_of(data) == 1);
    CHECK(s.stamp(ack) == 0);  // ACK and NAK take no number
    CHECK(seq_of(ack) == 0);
    CHECK(s.stamp(close) == 2);
    CHECK(seq_of(close) == 2);
    CHECK(s.stamp(nak) == 0);
    CHECK(s.stamp(negotiate) == 3);
    CHECK(seq_of(negotiate) == 3);

    // After headroom, as TcpTlsTransport serializes: the headroom is left alone.
    Bytes framed = serialize_frame(s.make_data({}, Bytes{0xD2}), 4);
    std::fill(framed.begin(), framed.begin() + 4, uint8_t{0xEE});
    CHECK(s.stamp(framed, 4) == 4);
    CHECK(Bytes(framed.begin(), framed.begin() + 4) == Bytes(4, 0xEE));
    CHECK(seq_of(Bytes(framed.begin() + 4, framed.end())) == 4);

    // MemoryTransport::send reports the number it gave.
    Loopback lb;
    CHECK(lb.ta.send(lb.sa.make_negotiate()) == 1);
    CHECK(lb.ta.send(lb.sa.make_ack(1)) == 0);
    CHECK(lb.ta.send(lb.sa.make_data({}, Bytes{0xD1})) == 2);
}

TEST_CASE("Session::stamp refuses a buffer without a frame header, before taking a number",
          "[transport][session]") {
    Session s(1, FeatureSet{});
    Bytes empty;
    CHECK_THROWS_AS(s.stamp(empty), std::invalid_argument);
    Bytes cut = frame_header(FrameType::DATA);
    cut.pop_back();
    CHECK_THROWS_AS(s.stamp(cut), std::invalid_argument);
    Bytes close = serialize_frame(s.make_close());  // a bare 14-byte header
    CHECK_THROWS_AS(s.stamp(close, 1), std::invalid_argument);
    CHECK_THROWS_AS(s.stamp(close, 100), std::invalid_argument);  // headroom past the end
    Bytes unknown = frame_header(static_cast<FrameType>(9));
    CHECK_THROWS_AS(s.stamp(unknown), std::invalid_argument);

    // None of them used up a number.
    CHECK(s.stamp(close) == 1);
}

TEST_CASE("MemoryTransport delivers a frame built before a reply went out",
          "[transport][session]") {
    // NKX014-R1: b's ACK of A1 took the number after `early`'s. a refused
    // that ACK as out of order, it could never be resent, and every later
    // frame from b was refused behind the gap: a got B1, never B2.
    Loopback lb;
    std::vector<Bytes> delivered_to_a;
    lb.ta.set_on_data([&](const DataPayload& d) { delivered_to_a.push_back(d.ciphertext); });

    const Frame early = lb.sb.make_data({}, Bytes{0xB1});  // built now, sent below
    lb.ta.send(lb.sa.make_data({}, Bytes{0xA1}));         // b ACKs it first
    lb.tb.send(early);
    lb.tb.send(lb.sb.make_data({}, Bytes{0xB2}));
    lb.ta.send(lb.sa.make_data({}, Bytes{0xA2}));

    CHECK(delivered_to_a == std::vector<Bytes>{Bytes{0xB1}, Bytes{0xB2}});
    CHECK(lb.delivered_to_b == std::vector<Bytes>{Bytes{0xA1}, Bytes{0xA2}});
    // Every ACK arrived and was applied: nothing waits, nothing was given up.
    CHECK(lb.sa.pending_retries() == 0);
    CHECK(lb.sb.pending_retries() == 0);
    CHECK(lb.sa.dropped_retries() == 0);
    CHECK(lb.sb.dropped_retries() == 0);
}

TEST_CASE("MemoryTransport: a gap on both sides no longer makes the sessions NAK each other forever",
          "[transport][session]") {
    // NKX014-R2: b NAKed a's frame that skipped ahead, a NAKed that NAK, b
    // NAKed a's NAK, ... synchronously, until the stack overflowed.
    Loopback lb;
    std::vector<Bytes> delivered_to_a;
    lb.ta.set_on_data([&](const DataPayload& d) { delivered_to_a.push_back(d.ciphertext); });

    SECTION("frames built and never sent") {
        // Each used to take a number: a gap in both directions. Built
        // frames take no number now, so there is no gap at all.
        const Frame never_a = lb.sa.make_data({}, Bytes{0xA1});
        const Frame never_b = lb.sb.make_data({}, Bytes{0xB1});
        (void)never_a;
        (void)never_b;
        lb.ta.send(lb.sa.make_data({}, Bytes{0xA2}));  // must return
        CHECK(lb.delivered_to_b == std::vector<Bytes>{Bytes{0xA2}});
    }

    SECTION("frames numbered and lost on the wire") {
        // A real gap on both sides: each side sends #1 and loses it.
        Bytes lost_a = serialize_frame(lb.sa.make_data({}, Bytes{0xA1}));
        Bytes lost_b = serialize_frame(lb.sb.make_data({}, Bytes{0xB1}));
        REQUIRE(lb.sa.stamp(lost_a) == 1);
        REQUIRE(lb.sb.stamp(lost_b) == 1);
        lb.sa.track_sent(lost_a);
        lb.sb.track_sent(lost_b);

        // Each #2 skips ahead and draws a NAK of #1, which the other side
        // applies without answering it.
        lb.ta.send(lb.sa.make_data({}, Bytes{0xA2}));  // must return
        lb.tb.send(lb.sb.make_data({}, Bytes{0xB2}));  // must return
        CHECK(lb.delivered_to_b.empty());
        CHECK(delivered_to_a.empty());

        // The NAKs made #1 due again; the resends fill both gaps.
        for (const Bytes& again : lb.sa.due_retries(0ms)) lb.tb.receive(again);
        for (const Bytes& again : lb.sb.due_retries(0ms)) lb.ta.receive(again);
        CHECK(lb.delivered_to_b == std::vector<Bytes>{Bytes{0xA1}, Bytes{0xA2}});
        CHECK(delivered_to_a == std::vector<Bytes>{Bytes{0xB1}, Bytes{0xB2}});
        CHECK(lb.sa.pending_retries() == 0);
        CHECK(lb.sb.pending_retries() == 0);
    }
}

TEST_CASE("Loopback sessions ACK every frame, so nothing is left to retry",
          "[transport][session]") {
    // The dr-demo pattern: NEGOTIATE, then DATA in both directions.
    Loopback lb;
    std::vector<Bytes> delivered_to_a;
    lb.ta.set_on_data([&](const DataPayload& d) { delivered_to_a.push_back(d.ciphertext); });

    lb.ta.send(lb.sa.make_negotiate());
    for (uint8_t round = 0; round < 3; ++round) {
        lb.ta.send(lb.sa.make_data({}, Bytes{0xA0, round}));
        lb.ta.send(lb.sa.make_data({}, Bytes{0xA1, round}));
        lb.tb.send(lb.sb.make_data({}, Bytes{0xB0, round}));
    }
    CHECK(lb.delivered_to_b.size() == 6);
    CHECK(delivered_to_a.size() == 3);
    CHECK(lb.sa.due_retries(0ms).empty());
    CHECK(lb.sb.due_retries(0ms).empty());
}

TEST_CASE("One million unacknowledged sends keep the retry queue bounded",
          "[transport][session][retry]") {
    Session s(1, FeatureSet{});
    Session peer_sess(2, FeatureSet{});
    MemoryTransport t(s);
    MemoryTransport peer(peer_sess);  // has no peer itself: its ACKs go nowhere
    t.set_peer(&peer);
    constexpr std::size_t kSends = 1'000'000;
    for (std::size_t i = 0; i < kSends; ++i) {
        t.send(s.make_data({}, Bytes{0xD0, 0xD1, 0xD2, 0xD3}));
    }
    CHECK(s.pending_retries() == Session::kMaxPendingFrames);
    CHECK(s.pending_retry_bytes() <= Session::kMaxPendingBytes);
    CHECK(s.dropped_retries() == kSends - Session::kMaxPendingFrames);
    CHECK(s.due_retries(0ms).size() == Session::kMaxPendingFrames);
}

TEST_CASE("The retry queue caps the bytes it holds",
          "[transport][session][retry]") {
    Session s(1, FeatureSet{});
    const Bytes quarter(Session::kMaxPendingBytes / 4, 0xC7);
    std::size_t frame_size = 0;
    for (int i = 0; i < 5; ++i) {
        frame_size = transmit(s, s.make_data({}, quarter)).size();
    }
    // A quarter of the budget plus the frame header: three fit, not four.
    CHECK(s.pending_retries() == 3);
    CHECK(s.pending_retry_bytes() == 3 * frame_size);
    CHECK(s.dropped_retries() == 2);

    // A frame larger than the whole budget is sent but never kept. Handed
    // over as an rvalue, it stays with the caller: nothing was moved or
    // copied for a frame the queue refused.
    Session big(2, FeatureSet{});
    Bytes wire = serialize_frame(big.make_data({}, Bytes(Session::kMaxPendingBytes, 0x11)));
    big.stamp(wire);
    const std::size_t wire_size = wire.size();
    big.track_sent(std::move(wire));
    CHECK(big.pending_retries() == 0);
    CHECK(big.pending_retry_bytes() == 0);
    CHECK(big.dropped_retries() == 1);
    CHECK(wire.size() == wire_size);  // refused, so not moved from
}

TEST_CASE("track_sent keeps a moved buffer without copying it",
          "[transport][session][retry]") {
    Session s(1, FeatureSet{});
    Bytes wire = serialize_frame(s.make_data({}, Bytes(4096, 0xC7)));
    s.stamp(wire);
    const Bytes expected = wire;
    const uint8_t* storage = wire.data();
    s.track_sent(std::move(wire));  // as TcpTlsTransport::send does
    REQUIRE(s.pending_retries() == 1);

    // Each resend but the last is a copy; the last one hands the queue's
    // own buffer over, and that is still the one track_sent was given.
    Bytes last;
    for (int round = 0; round < 100 && s.pending_retries() > 0; ++round) {
        for (Bytes& again : s.due_retries(0ms)) last = std::move(again);
    }
    CHECK(last == expected);
    CHECK(last.data() == storage);
}

TEST_CASE("A DATA frame goes out at most kMaxAttempts times, then leaves the queue",
          "[transport][session][retry]") {
    Session s(1, FeatureSet{});
    const Bytes wire = transmit(s, s.make_data({}, Bytes{0xD1}));  // the first send
    std::size_t sends = 1;
    // Bounded loop: before the fix the frame was resent forever.
    for (int round = 0; round < 100 && s.pending_retries() > 0; ++round) {
        for (const Bytes& again : s.due_retries(0ms)) {
            CHECK(again == wire);
            ++sends;
        }
    }
    CHECK(sends == Session::kMaxAttempts);
    CHECK(s.pending_retries() == 0);
    CHECK(s.pending_retry_bytes() == 0);
    CHECK(s.dropped_retries() == 1);
    CHECK(s.due_retries(0ms).empty());
}

TEST_CASE("NAKs cannot make a DATA frame go out more than kMaxAttempts times",
          "[transport][session][retry]") {
    Session s(1, FeatureSet{});
    const uint64_t seq = seq_of(transmit(s, s.make_data({}, Bytes{0xD1})));  // the first send
    std::size_t sends = 1;
    for (int i = 0; i < 20; ++i) {
        s.handle_feedback(nak_frame(seq));
        sends += s.due_retries(5s).size();  // due only because of the NAK
    }
    CHECK(sends == Session::kMaxAttempts);
    CHECK(s.pending_retries() == 0);
    CHECK(s.dropped_retries() == 1);
}

TEST_CASE("An ACK clears the retry queue up to the acknowledged frame",
          "[transport][session][retry]") {
    Session s(1, FeatureSet{});
    (void)transmit(s, s.make_data({}, Bytes{0x01}));
    const Bytes w2 = transmit(s, s.make_data({}, Bytes{0x02, 0x02}));
    const Bytes w3 = transmit(s, s.make_data({}, Bytes{0x03, 0x03, 0x03}));

    s.handle_feedback(ack_frame(seq_of(w2)));
    CHECK(s.pending_retries() == 1);
    CHECK(s.pending_retry_bytes() == w3.size());
    CHECK(s.dropped_retries() == 0);  // acknowledged, not dropped

    // ACKs are applied whatever their own number now, so one for a number
    // this side has not given yet must acknowledge nothing.
    s.handle_feedback(ack_frame(seq_of(w3) + 1));
    CHECK(s.pending_retries() == 1);

    // ACK and NAK frames without their payload change nothing.
    s.handle_feedback(bare_frame(FrameType::ACK));
    s.handle_feedback(bare_frame(FrameType::NAK));
    CHECK(s.pending_retries() == 1);
    CHECK(s.due_retries(5s).empty());  // the bare NAK did not make f3 due
}
