/// @file fuzz_frame.cpp
/// @brief libFuzzer harness: transport frames (src/transport.hpp).
///
/// The input is one frame as it arrives from the peer. Invariants:
///   - parse_frame() returns a frame or throws std::runtime_error;
///   - an accepted frame serializes back to the input bytes (NEGOTIATE's
///     two feature flags excepted: any non-zero byte reads as true and is
///     written back as 1) and parses again to an equal frame;
///   - a Session then takes the frame the way tls-recv and tls-send do
///     (on_receive, handle_feedback, retries) and answers, if at all, with
///     a well-formed ACK or NAK.

#include "fuzz_common.hpp"

#include "transport.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

namespace tp = nocturne::transport;
using nocturne::fuzz::check;
using nocturne::fuzz::Input;

std::optional<tp::Frame> try_parse(const tp::Bytes& raw) {
    try {
        return tp::parse_frame(raw);
    } catch (const std::runtime_error&) {
        return std::nullopt;  // Malformed input: refusing it is the expected outcome.
    }
}

bool same_features(const tp::FeatureSet& a, const tp::FeatureSet& b) {
    return a.version == b.version && a.supports_ratchet == b.supports_ratchet &&
           a.supports_signatures == b.supports_signatures;
}

bool same_frame(const tp::Frame& a, const tp::Frame& b) {
    if (a.header.type != b.header.type || a.header.flags != b.header.flags ||
        a.header.session_id != b.header.session_id || a.header.seq != b.header.seq) {
        return false;
    }
    if (a.negotiate.has_value() != b.negotiate.has_value() ||
        a.data.has_value() != b.data.has_value() || a.ack.has_value() != b.ack.has_value() ||
        a.nak.has_value() != b.nak.has_value()) {
        return false;
    }
    return (!a.negotiate || same_features(a.negotiate->features, b.negotiate->features)) &&
           (!a.data || (a.data->aad == b.data->aad && a.data->ciphertext == b.data->ciphertext)) &&
           (!a.ack || a.ack->ack_seq == b.ack->ack_seq) &&
           (!a.nak || a.nak->nak_seq == b.nak->nak_seq);
}

// Wire layout: type(1) flags(1) session_id(4) seq(8), payload from byte 14.
// A NEGOTIATE payload is a 4-byte length (always 4), version(2),
// supports_ratchet(1), supports_signatures(1).
constexpr std::size_t kPayloadAt         = 14;
constexpr std::size_t kRatchetFlagAt     = kPayloadAt + 4 + 2;
constexpr std::size_t kSignaturesFlagAt  = kRatchetFlagAt + 1;

void check_round_trip(const tp::Bytes& raw, const tp::Frame& frame) {
    const tp::Bytes again = tp::serialize_frame(frame);
    if (static_cast<tp::FrameType>(frame.header.type) == tp::FrameType::NEGOTIATE) {
        // The feature flags are booleans: any non-zero byte reads as true
        // and is written back as 1.
        tp::Bytes normalized = raw;
        normalized.at(kRatchetFlagAt)    = raw.at(kRatchetFlagAt) != 0 ? 1 : 0;
        normalized.at(kSignaturesFlagAt) = raw.at(kSignaturesFlagAt) != 0 ? 1 : 0;
        check(again == normalized, "an accepted NEGOTIATE frame must serialize back to its wire bytes");
    } else {
        check(again == raw, "an accepted frame must serialize back to its wire bytes");
    }
    const std::optional<tp::Frame> reparsed = try_parse(again);
    check(reparsed.has_value(), "a serialized frame must parse");
    check(same_frame(frame, *reparsed), "a frame must survive serialize + parse unchanged");
}

/// Hand the frame to a Session, as tls-recv (on_receive) and tls-send
/// (handle_feedback) do in nocturne-kx.cpp.
void check_session(const tp::Frame& frame) {
    tp::Session session{1, tp::FeatureSet{}};
    // Two DATA frames in flight, so an incoming ACK or NAK has retry
    // entries to act on.
    // A frame takes its number when it is sent (stamp), as in the transports.
    for (std::uint8_t i = 0; i < 2; ++i) {
        tp::Bytes wire = tp::serialize_frame(session.make_data(tp::Bytes{}, tp::Bytes{i}));
        (void)session.stamp(wire);
        session.track_sent(std::move(wire));
    }

    const tp::ReceiveResult result = session.on_receive(frame);
    if (const std::optional<tp::Frame>& feedback = result.reply) {
        const auto type = static_cast<tp::FrameType>(feedback->header.type);
        check(type == tp::FrameType::ACK || type == tp::FrameType::NAK,
              "a session answers a frame only with ACK or NAK");
        check(try_parse(tp::serialize_frame(*feedback)).has_value(),
              "a session's feedback frame must be well-formed");
    }
    session.handle_feedback(frame);
    (void)session.due_retries(std::chrono::milliseconds{0});
}

tp::Bytes with_byte(tp::Bytes b, std::size_t at, std::uint8_t value) {
    b.at(at) = value;
    return b;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const tp::Bytes raw(data, data + size);
    if (const std::optional<tp::Frame> frame = try_parse(raw)) {
        check_round_trip(raw, *frame);
        check_session(*frame);
    }
    return 0;
}

std::vector<Input> nocturne::fuzz::seeds() {
    // A new session per frame, so every frame below carries seq 1: in order
    // for a receiver that has seen nothing yet.
    const auto fresh = [] { return tp::Session{7, tp::FeatureSet{}}; };

    tp::Bytes negotiate = tp::serialize_frame(fresh().make_negotiate());
    tp::Bytes data      = tp::serialize_frame(fresh().make_data({'a', 'a', 'd'}, {1, 2, 3, 4}));
    tp::Bytes ack       = tp::serialize_frame(fresh().make_ack(2));

    tp::Session busy{9, tp::FeatureSet{}};
    (void)busy.make_close();  // Spend seq 1: the next frame arrives out of order.

    std::vector<Input> seeds;
    seeds.push_back(tp::serialize_frame(fresh().make_data({}, {})));
    seeds.push_back(tp::serialize_frame(fresh().make_nak(1)));
    seeds.push_back(tp::serialize_frame(fresh().make_close()));
    seeds.push_back(tp::serialize_frame(busy.make_data({}, {9})));  // seq 2: answered with a NAK
    seeds.push_back(with_byte(negotiate, kRatchetFlagAt, 0x02));  // non-zero reads as true
    seeds.push_back(with_byte(negotiate, kPayloadAt, 3));         // feature block of the wrong size
    seeds.push_back(std::move(negotiate));
    seeds.push_back(with_byte(data, kPayloadAt, 0xFF));           // AAD length runs past the end
    seeds.push_back(std::move(data));
    {
        // AAD and ciphertext lengths whose sum wraps to 0 in 32 bits. The
        // DATA bounds check once added them as uint32_t, passed, and the
        // copy then read 4 GiB past the end of the frame (fixed in 192a6f2).
        tp::Bytes wrapping = tp::serialize_frame(fresh().make_data({}, {}));
        std::fill_n(wrapping.begin() + kPayloadAt, 4, std::uint8_t{0xFF});  // aad_n = 2^32 - 1
        wrapping.at(kPayloadAt + 4) = 0x01;                                // ct_n = 1
        wrapping.resize(wrapping.size() + 16, 0x00);
        seeds.push_back(std::move(wrapping));
    }
    seeds.push_back(with_byte(ack, 0, 0x06));         // unknown frame type
    seeds.emplace_back(ack.begin(), ack.end() - 1);   // truncated
    tp::Bytes trailing = ack;
    trailing.push_back(0x00);                         // one byte too many
    seeds.push_back(std::move(trailing));
    seeds.push_back(std::move(ack));
    return seeds;
}
