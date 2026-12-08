#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <limits>
#include <new>
#include <optional>
#include <queue>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace nocturne {
namespace transport {

using Bytes = std::vector<uint8_t>;

// Protocol versions/features
struct FeatureSet {
    uint16_t version{1};
    bool supports_ratchet{true};
    bool supports_signatures{true};
};

// Frame types
enum class FrameType : uint8_t {
    NEGOTIATE = 1,
    DATA = 2,
    ACK = 3,
    NAK = 4,
    CLOSE = 5,
};

struct FrameHeader {
    uint8_t type; // FrameType
    uint8_t flags; // reserved
    uint32_t session_id; // local session identifier
    uint64_t seq; // sequence number: given when the frame is sent (Session::stamp); 0 for ACK/NAK
};

struct NegotiatePayload {
    FeatureSet features;
};

struct AckPayload { uint64_t ack_seq; };
struct NakPayload { uint64_t nak_seq; };

struct DataPayload {
    std::vector<uint8_t> ciphertext; // already encrypted at higher layer
    std::vector<uint8_t> aad;        // optional AAD from higher layer
};

struct Frame {
    FrameHeader header{};
    std::optional<NegotiatePayload> negotiate{};
    std::optional<DataPayload> data{};
    std::optional<AckPayload> ack{};
    std::optional<NakPayload> nak{};
};

// Simple serializer (network order = LE here for consistency with rest of project)
inline void write_u32(Bytes& out, uint32_t v){ out.push_back((uint8_t)(v&0xFF)); out.push_back((uint8_t)((v>>8)&0xFF)); out.push_back((uint8_t)((v>>16)&0xFF)); out.push_back((uint8_t)((v>>24)&0xFF)); }
inline void write_u64(Bytes& out, uint64_t v){ for(int i=0;i<8;i++) out.push_back((uint8_t)((v>>(8*i))&0xFF)); }
[[nodiscard]] inline uint32_t read_u32(const uint8_t* p){ return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24); }
[[nodiscard]] inline uint64_t read_u64(const uint8_t* p){ uint64_t v=0; for(int i=0;i<8;i++) v |= (uint64_t)p[i] << (8*i); return v; }
inline void store_u64(uint8_t* p, uint64_t v){ for(int i=0;i<8;i++) p[i] = (uint8_t)((v>>(8*i))&0xFF); }

// A serialized frame starts with its FrameHeader: type, flags, session id,
// then the sequence number.
inline constexpr std::size_t kFrameHeaderSize = 1 + 1 + 4 + 8;
inline constexpr std::size_t kFrameSeqOffset = 1 + 1 + 4;

[[nodiscard]] inline Bytes serialize_features(const FeatureSet& f){ Bytes b; b.reserve(4); b.push_back((uint8_t)(f.version & 0xFF)); b.push_back((uint8_t)((f.version>>8)&0xFF)); b.push_back((uint8_t)f.supports_ratchet); b.push_back((uint8_t)f.supports_signatures); return b; }
[[nodiscard]] inline FeatureSet parse_features(const Bytes& b){ if (b.size()!=4) throw std::runtime_error("feat size"); FeatureSet f{}; f.version = (uint16_t)(b[0] | (b[1]<<8)); f.supports_ratchet = b[2]!=0; f.supports_signatures = b[3]!=0; return f; }

// The size of serialize_frame(f), headroom excluded, worked out without
// serializing, so a transport can refuse an oversized frame before its
// payload is copied. A DATA frame without its payload counts as empty
// (serialize_frame refuses it); the sum saturates instead of wrapping.
[[nodiscard]] inline std::size_t serialized_size(const Frame& f) noexcept {
    switch ((FrameType)f.header.type) {
        case FrameType::NEGOTIATE: return kFrameHeaderSize + 4 + 4;  // length field, 4 feature bytes
        case FrameType::DATA: {
            std::size_t n = kFrameHeaderSize + 4 + 4;                // two length fields
            if (f.data) {
                constexpr std::size_t kMax = std::numeric_limits<std::size_t>::max();
                for (const std::size_t part : {f.data->aad.size(), f.data->ciphertext.size()}) {
                    n = part > kMax - n ? kMax : n + part;
                }
            }
            return n;
        }
        case FrameType::ACK:
        case FrameType::NAK: return kFrameHeaderSize + 8;
        default: return kFrameHeaderSize;  // CLOSE; serialize_frame refuses an unknown type
    }
}

// @p n as the 32-bit length field that carries it on the wire.
//
// @throws std::length_error when 32 bits cannot hold @p n: a length cut to
//         32 bits would not match the bytes that follow it.
[[nodiscard]] inline uint32_t wire_length(std::size_t n) {
    if (static_cast<uint64_t>(n) > std::numeric_limits<uint32_t>::max()) {
        throw std::length_error("transport: a field of " + std::to_string(n) +
                                " bytes does not fit a 32-bit length");
    }
    return static_cast<uint32_t>(n);
}

// @p headroom zero bytes come first, for a transport header the caller fills
// in (TcpTlsTransport's length prefix), so the wire buffer is allocated and
// the payload copied exactly once.
//
// @throws std::invalid_argument for a NEGOTIATE, DATA, ACK or NAK frame that
//         lacks the payload its type requires.
// @throws std::length_error, before anything is allocated, for a DATA field
//         longer than its 32-bit length field can say.
[[nodiscard]] inline Bytes serialize_frame(const Frame& f, std::size_t headroom = 0) {
    // A frame without the payload its type requires is a caller bug: refuse
    // it rather than read through an empty optional.
    auto payload = [](const auto& p, const char* type) -> const auto& {
        if (!p) throw std::invalid_argument(std::string("serialize_frame: ") + type + " frame without its payload");
        return *p;
    };
    // A DATA length used to be cast to 32 bits, so a field of 4 GiB or more
    // went out with a length that did not match its bytes (NKX014-R5).
    uint32_t aad_n = 0;
    uint32_t ct_n = 0;
    if ((FrameType)f.header.type == FrameType::DATA && f.data) {
        aad_n = wire_length(f.data->aad.size());
        ct_n = wire_length(f.data->ciphertext.size());
    }
    // Reserve the exact size up front: a DATA frame carries up to a whole
    // packet, and growing from 32 bytes re-copied it on every reallocation.
    Bytes out; out.reserve(headroom + serialized_size(f)); out.resize(headroom);
    out.push_back(f.header.type); out.push_back(f.header.flags);
    write_u32(out, f.header.session_id); write_u64(out, f.header.seq);
    switch ((FrameType)f.header.type) {
        case FrameType::NEGOTIATE: {
            auto fb = serialize_features(payload(f.negotiate, "NEGOTIATE").features);
            write_u32(out, (uint32_t)fb.size()); out.insert(out.end(), fb.begin(), fb.end());
            break;
        }
        case FrameType::DATA: {
            const auto& dp = payload(f.data, "DATA");
            write_u32(out, aad_n);
            write_u32(out, ct_n);
            out.insert(out.end(), dp.aad.begin(), dp.aad.end());
            out.insert(out.end(), dp.ciphertext.begin(), dp.ciphertext.end());
            break;
        }
        case FrameType::ACK: { write_u64(out, payload(f.ack, "ACK").ack_seq); break; }
        case FrameType::NAK: { write_u64(out, payload(f.nak, "NAK").nak_seq); break; }
        case FrameType::CLOSE: { break; }
        default: throw std::runtime_error("unknown frame type");
    }
    return out;
}

[[nodiscard]] inline Frame parse_frame(const Bytes& b) {
    if (b.size() < 1+1+4+8) throw std::runtime_error("frame too short");
    Frame f{}; size_t off=0; f.header.type=b[off++]; f.header.flags=b[off++]; f.header.session_id=read_u32(&b[off]); off+=4; f.header.seq=read_u64(&b[off]); off+=8;
    // Throws unless n more bytes follow off. off never passes b.size(), so
    // b.size() - off cannot wrap; off + n (or a sum of two lengths) can on a
    // 32-bit size_t, which let a huge length pass the check.
    auto need=[&](size_t n){ if (n > b.size() - off) throw std::runtime_error("frame truncated"); };
    switch ((FrameType)f.header.type) {
        case FrameType::NEGOTIATE: {
            need(4); uint32_t n = read_u32(&b[off]); off+=4; need(n);
            Bytes fb(b.begin()+off, b.begin()+off+n); off+=n;
            f.negotiate = NegotiatePayload{parse_features(fb)}; break;
        }
        case FrameType::DATA: {
            need(4+4); uint32_t aad_n=read_u32(&b[off]); off+=4; uint32_t ct_n=read_u32(&b[off]); off+=4;
            // Each length is checked on its own, before anything is allocated.
            need(aad_n); const size_t aad_off = off; off += aad_n;
            need(ct_n);  const size_t ct_off = off;  off += ct_n;
            // Build the payload in place; a local DataPayload copied into
            // f.data duplicated both buffers.
            DataPayload& dp = f.data.emplace();
            dp.aad.assign(b.begin()+aad_off, b.begin()+aad_off+aad_n);
            dp.ciphertext.assign(b.begin()+ct_off, b.begin()+ct_off+ct_n);
            break;
        }
        case FrameType::ACK: { need(8); f.ack = AckPayload{read_u64(&b[off])}; off+=8; break; }
        case FrameType::NAK: { need(8); f.nak = NakPayload{read_u64(&b[off])}; off+=8; break; }
        case FrameType::CLOSE: { break; }
        default: throw std::runtime_error("unknown frame type");
    }
    if (off != b.size()) throw std::runtime_error("trailing bytes");
    return f;
}

// Session state and reliability
struct RetryEntry { uint64_t seq; Bytes frame; std::chrono::steady_clock::time_point last_send; uint32_t attempts{0}; };

/// What Session::on_receive decided about an incoming frame.
enum class Verdict : uint8_t {
    Accept,      ///< The next frame in sequence, or an ACK/NAK: act on it (deliver DATA, apply ACK/NAK, ...).
    Duplicate,   ///< Its sequence number was accepted before: drop it.
    OutOfOrder,  ///< Frames before it are missing: drop it; the reply NAKs the first gap.
};

struct ReceiveResult {
    Verdict verdict;
    std::optional<Frame> reply;  ///< ACK/NAK for the caller to send to the peer, if any.

    /// True for the next frame in sequence and for every ACK/NAK. Any other
    /// frame must be neither delivered nor acted on.
    [[nodiscard]] bool accepted() const noexcept { return verdict == Verdict::Accept; }
};

// Sequencing and retry state of one connection.
//
// A Session belongs to exactly one connection: it numbers this side's DATA,
// NEGOTIATE and CLOSE frames from 1 and expects the peer's from 1. Give each
// connection a fresh Session. One kept across a reconnect starts the new
// connection mid-sequence, and the peer's fresh Session refuses every frame
// as skipping ahead.
//
// A frame takes its number when a transport commits it to the wire
// (stamp()), not when make_* builds it, so a frame that is never sent, or
// that send() refuses, leaves no gap, and frames may be sent in any order.
// Every send is a new frame: resends come from due_retries(). ACK and NAK
// frames carry no number.
//
// Not thread-safe: use a Session from one thread at a time.
class Session {
public:
    /// Sends of one DATA frame, the first one included, before the retry
    /// queue gives up on it.
    static constexpr uint32_t kMaxAttempts = 5;
    /// The retry queue holds at most this many unacknowledged DATA frames,
    static constexpr std::size_t kMaxPendingFrames = 256;
    /// and at most this many bytes of them. A frame that does not fit is
    /// still sent, but never retried.
    static constexpr std::size_t kMaxPendingBytes = std::size_t{32} * 1024 * 1024;

    explicit Session(uint32_t id, FeatureSet local): id_(id), local_(local) {}

    uint32_t id() const { return id_; }
    FeatureSet negotiated() const { return negotiated_.value_or(local_); }

    /// DATA frames waiting for an ACK, and the bytes they hold.
    [[nodiscard]] std::size_t pending_retries() const noexcept { return retries_.size(); }
    [[nodiscard]] std::size_t pending_retry_bytes() const noexcept { return retry_bytes_; }
    /// DATA frames the retry queue let go of without an ACK: refused
    /// because it was full, or dropped after kMaxAttempts sends.
    [[nodiscard]] uint64_t dropped_retries() const noexcept { return dropped_retries_; }

    // Build frames. They carry no sequence number (0): a transport gives a
    // DATA, NEGOTIATE or CLOSE frame its number when it sends it (stamp()).
    // ACK and NAK frames are outside the sequence and keep 0.
    Frame make_negotiate() const { Frame f{}; f.header={ (uint8_t)FrameType::NEGOTIATE, 0, id_, 0}; f.negotiate = NegotiatePayload{local_}; return f; }
    // Sink parameters: pass rvalues (std::move) to hand the buffers over
    // without copying them.
    Frame make_data(Bytes aad, Bytes ciphertext) const { Frame f{}; f.header={ (uint8_t)FrameType::DATA, 0, id_, 0}; f.data = DataPayload{std::move(ciphertext), std::move(aad)}; return f; }
    Frame make_ack(uint64_t ack_seq) const { Frame f{}; f.header={ (uint8_t)FrameType::ACK, 0, id_, 0}; f.ack = AckPayload{ack_seq}; return f; }
    Frame make_nak(uint64_t nak_seq) const { Frame f{}; f.header={ (uint8_t)FrameType::NAK, 0, id_, 0}; f.nak = NakPayload{nak_seq}; return f; }
    Frame make_close() const { Frame f{}; f.header={ (uint8_t)FrameType::CLOSE, 0, id_, 0}; return f; }

    // Gives the frame serialized in @p wire, after @p headroom bytes (the
    // headroom passed to serialize_frame), this side's next sequence number,
    // writes it into the frame's header and returns it. An ACK or NAK takes
    // no number: it goes out with 0, and 0 is returned.
    //
    // A transport calls this once nothing but the write itself can refuse
    // the frame, right before writing it, so the numbers follow the order
    // frames go on the wire. A NEGOTIATE or CLOSE is never resent, and a
    // DATA frame only while the retry queue holds it, so a numbered frame
    // the peer never receives can block this direction for good.
    //
    // @throws std::invalid_argument, before taking a number, unless @p wire
    //         holds a frame header of a known type after @p headroom.
    uint64_t stamp(Bytes& wire, std::size_t headroom = 0) {
        if (wire.size() < kFrameHeaderSize || headroom > wire.size() - kFrameHeaderSize) {
            throw std::invalid_argument("Session::stamp: no frame header after the headroom");
        }
        uint64_t seq = 0;
        switch ((FrameType)wire[headroom]) {
            case FrameType::NEGOTIATE:
            case FrameType::DATA:
            case FrameType::CLOSE: seq = next_seq_++; break;
            case FrameType::ACK:
            case FrameType::NAK: break;
            default: throw std::invalid_argument("Session::stamp: unknown frame type");
        }
        store_u64(&wire[headroom + kFrameSeqOffset], seq);
        return seq;
    }

    // Sequence check for an incoming frame. DATA, NEGOTIATE and CLOSE frames
    // are sequenced: only the next one is accepted. The caller delivers
    // DATA, or acts on any other frame, only when the result is accepted(),
    // and sends the reply, if there is one, to the peer.
    //
    // ACK and NAK frames are feedback on this side's own frames, outside the
    // peer's sequence. An ACK is cumulative and a NAK only makes a frame due
    // again, within kMaxAttempts, so a late or repeated one does no harm.
    // They are accepted whatever their number, leave the peer's sequence
    // alone and are never answered: an ACK/NAK used to take a number, so one
    // that never arrived blocked its direction for good, and two sessions
    // with a gap each NAKed the other's NAKs until the stack overflowed.
    [[nodiscard]] ReceiveResult on_receive(const Frame& f) {
        const auto type = (FrameType)f.header.type;
        if (type == FrameType::ACK || type == FrameType::NAK) {
            return {Verdict::Accept, std::nullopt};
        }
        if (f.header.seq <= remote_seq_) {
            // A duplicate (a resend or a replay): ACK the last frame accepted.
            return {Verdict::Duplicate, make_ack(remote_seq_)};
        }
        if (f.header.seq != remote_seq_ + 1) {
            // A gap: NAK the first missing frame; this one waits for a resend.
            return {Verdict::OutOfOrder, make_nak(remote_seq_ + 1)};
        }
        remote_seq_ = f.header.seq;
        switch (type) {
            case FrameType::NEGOTIATE:
                // Sequenced like any other frame: a NEGOTIATE never rewinds
                // the peer's sequence, so it cannot reopen old numbers.
                if (f.negotiate) negotiated_ = f.negotiate->features;
                return {Verdict::Accept, std::nullopt};
            case FrameType::DATA:
                return {Verdict::Accept, make_ack(f.header.seq)};
            default:
                return {Verdict::Accept, std::nullopt};
        }
    }

    // Reliability: keeps a sent DATA frame for retry. @p wire holds the
    // frame as stamp() left it, after @p headroom bytes; the queue keeps the
    // whole buffer, as it went on the wire, under the number stamp() gave
    // it. Other frame types are not kept. The const overload copies the
    // bytes, and only once the queue has admitted the frame; the rvalue
    // overload takes the buffer over, and leaves it with the caller when
    // the queue has no room for it. A DATA frame the queue cannot keep (no
    // room left, or no memory for it) is still sent but never retried, and
    // dropped_retries() counts it.
    void track_sent(const Bytes& wire, std::size_t headroom = 0) noexcept { keep_for_retry(wire, headroom); }
    void track_sent(Bytes&& wire, std::size_t headroom = 0) noexcept { keep_for_retry(std::move(wire), headroom); }

    // On ACK/NAK
    void handle_feedback(const Frame& f) {
        if ((FrameType)f.header.type == FrameType::ACK && f.ack) {
            const auto ack = f.ack->ack_seq;
            // This side has numbered frames 1 .. next_seq_ - 1 so far: an
            // ACK beyond them acknowledges nothing it sent.
            if (ack >= next_seq_) return;
            // ACKs are cumulative: drop every frame up to ack.
            for (const auto& e : retries_) if (e.seq <= ack) retry_bytes_ -= e.frame.size();
            retries_.erase(std::remove_if(retries_.begin(), retries_.end(), [&](const RetryEntry& e){ return e.seq <= ack; }), retries_.end());
        } else if ((FrameType)f.header.type == FrameType::NAK && f.nak) {
            const auto want = f.nak->nak_seq;
            // Due at the next due_retries(), where the resend counts as an
            // attempt like any other.
            for (auto& e : retries_) if (e.seq == want) e.last_send = std::chrono::steady_clock::now() - std::chrono::seconds(10);
        }
    }

    // Collect frames to retry (caller will resend). A frame goes out at most
    // kMaxAttempts times in all: its last resend hands the bytes over and
    // drops it from the queue, and dropped_retries() counts it.
    std::vector<Bytes> due_retries(std::chrono::milliseconds interval = std::chrono::milliseconds(500)) {
        std::vector<Bytes> out;
        const auto now = std::chrono::steady_clock::now();
        for (auto& e : retries_) {
            if (e.attempts >= kMaxAttempts || now - e.last_send < interval) continue;
            // The entry changes only once push_back has succeeded, so a
            // bad_alloc leaves the counters consistent.
            if (e.attempts + 1 < kMaxAttempts) {
                out.push_back(e.frame);  // the queue keeps its copy for the next retry
            } else {
                const std::size_t n = e.frame.size();
                out.push_back(std::move(e.frame));  // last send: no copy, the entry goes below
                retry_bytes_ -= n;
                ++dropped_retries_;
            }
            e.last_send = now;
            ++e.attempts;
        }
        retries_.erase(std::remove_if(retries_.begin(), retries_.end(), [](const RetryEntry& e){ return e.attempts >= kMaxAttempts; }), retries_.end());
        return out;
    }

private:
    // track_sent for both overloads: Buffer is const Bytes& (copied) or
    // Bytes (moved). The copy or move is made only for an admitted frame.
    template <class Buffer>
    void keep_for_retry(Buffer&& wire, std::size_t headroom) noexcept {
        if (wire.size() < kFrameHeaderSize || headroom > wire.size() - kFrameHeaderSize ||
            (FrameType)wire[headroom] != FrameType::DATA) {
            return;
        }
        const std::size_t n = wire.size();
        // retry_bytes_ never exceeds kMaxPendingBytes, so this cannot wrap.
        if (retries_.size() >= kMaxPendingFrames || n > kMaxPendingBytes - retry_bytes_) {
            ++dropped_retries_;
            return;
        }
        const uint64_t seq = read_u64(&wire[headroom + kFrameSeqOffset]);
        try {
            retries_.push_back(RetryEntry{seq, Bytes(std::forward<Buffer>(wire)),
                                          std::chrono::steady_clock::now(), 1});
        } catch (const std::bad_alloc&) {
            // The frame goes out anyway; only its retry is lost.
            ++dropped_retries_;
            return;
        }
        retry_bytes_ += n;
    }

    uint32_t id_;
    FeatureSet local_{};
    std::optional<FeatureSet> negotiated_{};
    uint64_t next_seq_{1};
    uint64_t remote_seq_{0};
    std::vector<RetryEntry> retries_{};
    std::size_t retry_bytes_{0};      // sum of retries_[i].frame.size()
    uint64_t dropped_retries_{0};
};

// Memory transport adapter (loopback or test)
class MemoryTransport {
public:
    using SendHook = std::function<void(const Bytes&)>;

    explicit MemoryTransport(Session& sess): sess_(sess) {}

    void set_peer(MemoryTransport* peer){ peer_ = peer; }

    void set_on_data(std::function<void(const DataPayload&)> cb){ on_data_ = std::move(cb); }

    // Sends a frame to the peer: numbers it (Session::stamp), keeps a DATA
    // frame for retry, then delivers it. Returns the number it went out
    // with; 0 for an ACK or NAK.
    //
    // @throws std::logic_error without a peer, before the frame takes a
    //         number: nothing would carry it, and a numbered frame that never
    //         arrives leaves a gap that a NEGOTIATE or CLOSE, which are never
    //         resent, could not fill.
    uint64_t send(const Frame& f){
        if (!peer_) throw std::logic_error("MemoryTransport::send without a peer");
        auto raw = serialize_frame(f);
        const uint64_t seq = sess_.stamp(raw);
        // Tracked before delivery, because the peer can ACK the frame
        // synchronously from inside receive(). The retry queue needs its own
        // bytes, so it copies them, but only if it keeps the frame.
        sess_.track_sent(raw);
        peer_->receive(raw);
        return seq;
    }

    void receive(const Bytes& raw){
        auto f = parse_frame(raw);
        const auto r = sess_.on_receive(f);
        // The reply is our ACK/NAK of the peer's sequence numbers: it goes
        // to the peer only. Our own retry queue holds our sequence numbers.
        // The peer never answers an ACK or NAK, so this recursion ends there.
        if (r.reply && peer_) peer_->receive(serialize_frame(*r.reply));
        // A duplicate, or a frame that skipped ahead, is never delivered or
        // acted on.
        if (!r.accepted()) return;
        switch ((FrameType)f.header.type) {
            case FrameType::DATA: if (on_data_) on_data_(*f.data); break;
            case FrameType::ACK:
            case FrameType::NAK: sess_.handle_feedback(f); break;
            default: break;
        }
    }

    // Resend due frames
    void pump_retries(){
        auto frames = sess_.due_retries();
        for (auto& raw : frames) if (peer_) peer_->receive(raw);
    }

private:
    Session& sess_;
    MemoryTransport* peer_{nullptr};
    std::function<void(const DataPayload&)> on_data_{};
};

} // namespace transport
} // namespace nocturne
