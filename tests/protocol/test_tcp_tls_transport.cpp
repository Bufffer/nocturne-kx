// TCP/TLS transport adapter loopback tests (P2.5).
//
// In-process roundtrip: a server thread accepts on 127.0.0.1, client connects,
// frames travel through the actual TLS pipe, parse_frame round-trips them.
// Self-signed Ed25519 X.509 cert is generated on the fly with the OpenSSL EVP
// API and written to a tempdir for SSL_CTX_use_certificate_chain_file().
//
// Tests:
//   1. Plain TLS 1.3 — no client cert; the client verifies the server
//      against the self-signed cert as its CA.
//   2. mTLS — server requires client cert; same self-signed pair acts as
//      both server cert and client cert (OK for a loopback test).
//   3. Bad cert path is rejected up front.
//   4. Robustness: socket ownership, time limits, misbehaving peers,
//      framing, dual-stack listening, server verification (NKX-AUD-011,
//      -012, -013).
//   5. Windows only: the default trust store includes the roots Windows
//      trusts for TLS servers (Review TLS-8).
//
// Builds on Linux and Windows (MSYS2); peers that misbehave use the OS
// socket API directly.

#include <catch2/catch_test_macros.hpp>

#include "transport.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

// The Windows SDK's <windows.h> defines function-like min and max macros
// for C++ unless NOMINMAX is set. MinGW's headers and libstdc++ keep them
// away, so no CI compiler would see a bare min()/max() call that breaks
// MSVC (Review TLS-6). Everything tcp_tls_transport.hpp includes is
// included above, so only the header's own code is compiled under them.
#if !defined(min) && !defined(max)
#define min(a, b) (((a) < (b)) ? (a) : (b))
#define max(a, b) (((a) > (b)) ? (a) : (b))
#define NOCTURNE_TEST_MINMAX_MACROS
#endif
#include "tcp_tls_transport.hpp"
#ifdef NOCTURNE_TEST_MINMAX_MACROS
#undef min
#undef max
#undef NOCTURNE_TEST_MINMAX_MACROS
#endif

using nocturne::transport::Bytes;
using nocturne::transport::DataPayload;
using nocturne::transport::FeatureSet;
using nocturne::transport::Frame;
using nocturne::transport::FrameType;
using nocturne::transport::Session;
using nocturne::transport::tls::TcpTlsTransport;
using nocturne::transport::tls::TlsAcceptor;
using nocturne::transport::tls::TlsAcceptorBusy;
using nocturne::transport::tls::TlsConfig;
using nocturne::transport::tls::TlsConnectionError;
using nocturne::transport::tls::TlsTimeoutError;
using namespace std::chrono_literals;

namespace {

// The names hostname verification can match in the default test cert.
constexpr const char* kLoopbackSans = "DNS:localhost,IP:127.0.0.1,IP:::1";

// Generate an Ed25519 self-signed cert (CN=localhost, subjectAltName @p san)
// and write cert + key to the given file paths in PEM. Throws on any
// OpenSSL failure — we do not expect this to fail on Ubuntu CI.
void generate_self_signed_pem(const std::string& cert_path,
                              const std::string& key_path,
                              const std::string& san) {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    REQUIRE(kctx != nullptr);
    REQUIRE(EVP_PKEY_keygen_init(kctx) == 1);
    EVP_PKEY* pkey = nullptr;
    REQUIRE(EVP_PKEY_keygen(kctx, &pkey) == 1);
    EVP_PKEY_CTX_free(kctx);
    REQUIRE(pkey != nullptr);

    X509* x = X509_new();
    REQUIRE(x != nullptr);
    REQUIRE(ASN1_INTEGER_set(X509_get_serialNumber(x), 1) == 1);
    REQUIRE(X509_gmtime_adj(X509_getm_notBefore(x), 0) != nullptr);
    REQUIRE(X509_gmtime_adj(X509_getm_notAfter(x), 60 * 60 * 24) != nullptr);
    REQUIRE(X509_set_pubkey(x, pkey) == 1);

    // Build the name separately: OpenSSL 4 returns a const X509_NAME* from
    // X509_get_subject_name, so editing it in place no longer compiles.
    X509_NAME* name = X509_NAME_new();
    REQUIRE(name != nullptr);
    REQUIRE(X509_NAME_add_entry_by_txt(
                name, "CN", MBSTRING_ASC,
                reinterpret_cast<const unsigned char*>("localhost"),
                -1, -1, 0) == 1);
    REQUIRE(X509_set_subject_name(x, name) == 1);  // Both setters copy the name.
    REQUIRE(X509_set_issuer_name(x, name) == 1);
    X509_NAME_free(name);

    // The names a client checks the certificate against.
    X509V3_CTX v3{};
    X509V3_set_ctx_nodb(&v3);
    X509V3_set_ctx(&v3, x, x, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_nconf_nid(nullptr, &v3, NID_subject_alt_name, san.c_str());
    REQUIRE(ext != nullptr);
    REQUIRE(X509_add_ext(x, ext, -1) == 1);
    X509_EXTENSION_free(ext);

    // Ed25519 self-sign requires nullptr digest.
    REQUIRE(X509_sign(x, pkey, nullptr) > 0);

    {
        FILE* f = std::fopen(key_path.c_str(), "wb");
        REQUIRE(f != nullptr);
        REQUIRE(PEM_write_PrivateKey(f, pkey, nullptr, nullptr, 0,
                                     nullptr, nullptr) == 1);
        std::fclose(f);
    }
    {
        FILE* f = std::fopen(cert_path.c_str(), "wb");
        REQUIRE(f != nullptr);
        REQUIRE(PEM_write_X509(f, x) == 1);
        std::fclose(f);
    }

    X509_free(x);
    EVP_PKEY_free(pkey);
}

struct EphemeralCert {
    std::filesystem::path dir;
    std::string cert;
    std::string key;

    explicit EphemeralCert(const std::string& san = kLoopbackSans) {
        auto ns = std::chrono::steady_clock::now().time_since_epoch().count();
        dir = std::filesystem::temp_directory_path() /
              ("nocturne-tls-test-" +
               std::to_string(reinterpret_cast<uintptr_t>(this)) + "-" +
               std::to_string(static_cast<uint64_t>(ns)));
        std::filesystem::create_directories(dir);
        cert = (dir / "cert.pem").string();
        key  = (dir / "key.pem").string();
        generate_self_signed_pem(cert, key, san);
    }
    ~EphemeralCert() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

// Plain TCP endpoints for the tests that need a peer which misbehaves or
// watches what the transport does to its connection. They use the OS API
// directly, not the transport's own socket helpers.
#ifdef _WIN32
using raw_handle = SOCKET;
constexpr raw_handle kRawInvalid = INVALID_SOCKET;
void raw_close(raw_handle h) { ::closesocket(h); }
#else
using raw_handle = int;
constexpr raw_handle kRawInvalid = -1;
void raw_close(raw_handle h) { ::close(h); }
#endif
#ifdef MSG_NOSIGNAL
constexpr int kRawSendFlags = MSG_NOSIGNAL;
#else
constexpr int kRawSendFlags = 0;
#endif

// True once @p h is readable (data, EOF or a pending error); false on timeout.
bool raw_wait_readable(raw_handle h, std::chrono::milliseconds timeout) {
#ifdef _WIN32
    fd_set rd;
    FD_ZERO(&rd);
    FD_SET(h, &rd);
    timeval tv{};
    tv.tv_sec = static_cast<long>(timeout.count() / 1000);
    tv.tv_usec = static_cast<long>((timeout.count() % 1000) * 1000);
    return ::select(0, &rd, nullptr, nullptr, &tv) > 0;
#else
    pollfd p{};
    p.fd = h;
    p.events = POLLIN;
    return ::poll(&p, 1, static_cast<int>(timeout.count())) > 0;
#endif
}

class RawSocket {
public:
    RawSocket() = default;
    explicit RawSocket(raw_handle h) : h_(h) {}
    RawSocket(RawSocket&& other) noexcept : h_(std::exchange(other.h_, kRawInvalid)) {}
    RawSocket& operator=(RawSocket&& other) noexcept {
        if (this != &other) {
            close();
            h_ = std::exchange(other.h_, kRawInvalid);
        }
        return *this;
    }
    RawSocket(const RawSocket&) = delete;
    RawSocket& operator=(const RawSocket&) = delete;
    ~RawSocket() { close(); }

    void close() {
        if (h_ != kRawInvalid) raw_close(std::exchange(h_, kRawInvalid));
    }
    bool valid() const { return h_ != kRawInvalid; }
    raw_handle get() const { return h_; }

    // Blocking TCP connect to the loopback address of @p family.
    static RawSocket connect_loopback(uint16_t port, int family = AF_INET) {
        nocturne::transport::tls::detail::ensure_winsock_initialized();
        RawSocket s(::socket(family, SOCK_STREAM, IPPROTO_TCP));
        REQUIRE(s.valid());
        sockaddr_storage ss{};
        socklen_t len = 0;
        if (family == AF_INET6) {
            auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
            a->sin6_family = AF_INET6;
            a->sin6_port = htons(port);
            a->sin6_addr.s6_addr[15] = 1;  // ::1
            len = sizeof(sockaddr_in6);
        } else {
            auto* a = reinterpret_cast<sockaddr_in*>(&ss);
            a->sin_family = AF_INET;
            a->sin_port = htons(port);
            a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            len = sizeof(sockaddr_in);
        }
        REQUIRE(::connect(s.get(), reinterpret_cast<const sockaddr*>(&ss), len) == 0);
        return s;
    }

    void send_all(std::string_view data) {
        while (!data.empty()) {
            const auto n = ::send(h_, data.data(), static_cast<int>(data.size()),
                                  kRawSendFlags);
            REQUIRE(n > 0);
            data.remove_prefix(static_cast<std::size_t>(n));
        }
    }

    // Reads whatever one recv() returns within @p timeout (0 on timeout or EOF).
    std::size_t recv_some(std::chrono::milliseconds timeout) {
        if (!raw_wait_readable(h_, timeout)) return 0;
        char buf[16384];
        const auto n = ::recv(h_, buf, static_cast<int>(sizeof(buf)), 0);
        return n > 0 ? static_cast<std::size_t>(n) : 0;
    }

    // Discards incoming data until the peer closes the connection (EOF or
    // reset). False if it is still open after @p timeout.
    bool wait_peer_closed(std::chrono::milliseconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            if (left.count() <= 0 || !raw_wait_readable(h_, left)) return false;
            char buf[4096];
            if (::recv(h_, buf, static_cast<int>(sizeof(buf)), 0) <= 0) return true;
        }
    }

private:
    raw_handle h_ = kRawInvalid;
};

// A plain TCP listener on 127.0.0.1 with an ephemeral port. A non-zero
// @p rcvbuf sets SO_RCVBUF, which accepted connections inherit.
class RawListener {
public:
    explicit RawListener(int backlog = 8, int rcvbuf = 0) {
        nocturne::transport::tls::detail::ensure_winsock_initialized();
        sock_ = RawSocket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        REQUIRE(sock_.valid());
        if (rcvbuf > 0) {
            REQUIRE(::setsockopt(sock_.get(), SOL_SOCKET, SO_RCVBUF,
                                 reinterpret_cast<const char*>(&rcvbuf), sizeof(rcvbuf)) == 0);
        }
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        REQUIRE(::bind(sock_.get(), reinterpret_cast<const sockaddr*>(&a), sizeof(a)) == 0);
        REQUIRE(::listen(sock_.get(), backlog) == 0);
        socklen_t len = sizeof(a);
        REQUIRE(::getsockname(sock_.get(), reinterpret_cast<sockaddr*>(&a), &len) == 0);
        port_ = ntohs(a.sin_port);
    }

    uint16_t port() const { return port_; }

    RawSocket accept_within(std::chrono::milliseconds timeout) {
        if (!raw_wait_readable(sock_.get(), timeout)) return RawSocket{};
        return RawSocket(::accept(sock_.get(), nullptr, nullptr));
    }

private:
    RawSocket sock_;
    uint16_t port_ = 0;
};

// Starts a non-blocking connect to 127.0.0.1:@p port and waits up to
// @p wait for it. Returns the socket if it connected, an invalid one if it
// is still pending after @p wait (the socket is then closed).
RawSocket connect_loopback_within(uint16_t port, std::chrono::milliseconds wait) {
    RawSocket s(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    REQUIRE(s.valid());
#ifdef _WIN32
    u_long on = 1;
    REQUIRE(::ioctlsocket(s.get(), FIONBIO, &on) == 0);
#else
    REQUIRE(::fcntl(s.get(), F_SETFL, ::fcntl(s.get(), F_GETFL, 0) | O_NONBLOCK) != -1);
#endif
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    (void)::connect(s.get(), reinterpret_cast<const sockaddr*>(&a), sizeof(a));
#ifdef _WIN32
    fd_set wr, ex;
    FD_ZERO(&wr);
    FD_ZERO(&ex);
    FD_SET(s.get(), &wr);
    FD_SET(s.get(), &ex);
    timeval tv{};
    tv.tv_sec = static_cast<long>(wait.count() / 1000);
    tv.tv_usec = static_cast<long>((wait.count() % 1000) * 1000);
    const bool done = ::select(0, nullptr, &wr, &ex, &tv) > 0;
#else
    pollfd p{};
    p.fd = s.get();
    p.events = POLLOUT;
    const bool done = ::poll(&p, 1, static_cast<int>(wait.count())) > 0;
#endif
    if (!done) return RawSocket{};
    int err = 0;
    socklen_t len = sizeof(err);
    REQUIRE(::getsockopt(s.get(), SOL_SOCKET, SO_ERROR,
                         reinterpret_cast<char*>(&err), &len) == 0);
    REQUIRE(err == 0);
    return s;
}

// Connects to @p port and hangs up at once when destroyed, unless
// dismissed. Declared after a test's futures (so destroyed before them), it
// releases a server thread still blocked in accept() when a check fails
// early: the test then fails instead of hanging. Never throws.
class AcceptUnblocker {
public:
    explicit AcceptUnblocker(uint16_t port) : port_(port) {}
    AcceptUnblocker(const AcceptUnblocker&) = delete;
    AcceptUnblocker& operator=(const AcceptUnblocker&) = delete;
    void dismiss() noexcept { port_ = 0; }
    ~AcceptUnblocker() {
        if (port_ == 0) return;
        // IPv4 first, then IPv6: the listener may be bound to either.
        if (poke(AF_INET)) return;
        (void)poke(AF_INET6);
    }

private:
    bool poke(int family) const noexcept {
        const raw_handle h = ::socket(family, SOCK_STREAM, IPPROTO_TCP);
        if (h == kRawInvalid) return false;
        sockaddr_storage ss{};
        socklen_t len = 0;
        if (family == AF_INET6) {
            auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
            a->sin6_family = AF_INET6;
            a->sin6_port = htons(port_);
            a->sin6_addr.s6_addr[15] = 1;  // ::1
            len = sizeof(sockaddr_in6);
        } else {
            auto* a = reinterpret_cast<sockaddr_in*>(&ss);
            a->sin_family = AF_INET;
            a->sin_port = htons(port_);
            a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            len = sizeof(sockaddr_in);
        }
        const bool ok = ::connect(h, reinterpret_cast<const sockaddr*>(&ss), len) == 0;
        raw_close(h);
        return ok;
    }

    uint16_t port_;
};

// True if this host can bind [::1] (some CI containers have no IPv6).
bool ipv6_loopback_available() {
    nocturne::transport::tls::detail::ensure_winsock_initialized();
    RawSocket s(::socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
    if (!s.valid()) return false;
    sockaddr_in6 a{};
    a.sin6_family = AF_INET6;
    a.sin6_addr.s6_addr[15] = 1;  // ::1
    return ::bind(s.get(), reinterpret_cast<const sockaddr*>(&a), sizeof(a)) == 0;
}

// True if a plain socket can bind 127.0.0.1:@p port and listen on it; it
// sets SO_REUSEADDR first when @p reuse. The socket is closed again.
bool can_listen_on_loopback(uint16_t port, bool reuse) {
    nocturne::transport::tls::detail::ensure_winsock_initialized();
    RawSocket s(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    REQUIRE(s.valid());
    if (reuse) {
        int yes = 1;
        REQUIRE(::setsockopt(s.get(), SOL_SOCKET, SO_REUSEADDR,
                             reinterpret_cast<const char*>(&yes), sizeof(yes)) == 0);
    }
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    return ::bind(s.get(), reinterpret_cast<const sockaddr*>(&a), sizeof(a)) == 0 &&
           ::listen(s.get(), 1) == 0;
}

#ifndef _WIN32
// Uses up every descriptor the process may open: lowers the soft
// RLIMIT_NOFILE a little above the lowest free descriptor and fills the
// rest with dup()s of @p fd. Restores both when destroyed, so a failed
// check cannot leave the process unable to open files.
class DescriptorExhaustion {
public:
    explicit DescriptorExhaustion(int fd) {
        REQUIRE(::getrlimit(RLIMIT_NOFILE, &saved_) == 0);
        const int lowest_free = ::dup(fd);
        REQUIRE(lowest_free >= 0);
        ::close(lowest_free);
        rlimit low = saved_;
        low.rlim_cur = static_cast<rlim_t>(lowest_free) + 16;
        if (saved_.rlim_max != RLIM_INFINITY && low.rlim_cur > saved_.rlim_max) {
            low.rlim_cur = saved_.rlim_max;
        }
        REQUIRE(::setrlimit(RLIMIT_NOFILE, &low) == 0);
        fillers_.reserve(64);
        for (int i = 0; i < 64; ++i) {  // at most 16 are needed
            const int dup_fd = ::dup(fd);
            if (dup_fd < 0) {
                exhausted_ = errno == EMFILE;
                break;
            }
            fillers_.push_back(dup_fd);
        }
    }
    DescriptorExhaustion(const DescriptorExhaustion&) = delete;
    DescriptorExhaustion& operator=(const DescriptorExhaustion&) = delete;
    ~DescriptorExhaustion() {
        for (const int f : fillers_) ::close(f);
        (void)::setrlimit(RLIMIT_NOFILE, &saved_);
    }

    bool exhausted() const { return exhausted_; }

private:
    rlimit saved_{};
    std::vector<int> fillers_;
    bool exhausted_ = false;
};
#endif

// A TLS client driven by OpenSSL directly, for byte streams TcpTlsTransport
// never produces (a frame cut off half-way). It does not verify the server.
class RawTlsClient {
public:
    explicit RawTlsClient(uint16_t port)
        : ctx_(SSL_CTX_new(TLS_client_method())),
          sock_(RawSocket::connect_loopback(port)) {
        REQUIRE(ctx_ != nullptr);
        SSL_CTX_set_verify(ctx_.get(), SSL_VERIFY_NONE, nullptr);
        ssl_.reset(SSL_new(ctx_.get()));
        REQUIRE(ssl_ != nullptr);
        REQUIRE(SSL_set_fd(ssl_.get(), static_cast<int>(sock_.get())) == 1);
        REQUIRE(SSL_connect(ssl_.get()) == 1);
    }

    void write(const Bytes& b) {
        size_t written = 0;
        REQUIRE(SSL_write_ex(ssl_.get(), b.data(), b.size(), &written) == 1);
    }

    // write() for a peer that may already have hung up: false if it has.
    bool try_write(const Bytes& b) {
        size_t written = 0;
        const bool ok = SSL_write_ex(ssl_.get(), b.data(), b.size(), &written) == 1;
        ERR_clear_error();
        return ok;
    }

    // Encrypts @p plaintext into TLS records without sending them, so the
    // test can deliver their bytes itself (send_raw). Everything written
    // through TLS afterwards goes to memory, not to the socket.
    Bytes seal(const Bytes& plaintext) {
        BIO* mem = BIO_new(BIO_s_mem());
        REQUIRE(mem != nullptr);
        SSL_set0_wbio(ssl_.get(), mem);  // the SSL owns it from here
        write(plaintext);
        Bytes records(static_cast<std::size_t>(BIO_pending(mem)));
        REQUIRE(BIO_read(mem, records.data(), static_cast<int>(records.size())) ==
                static_cast<int>(records.size()));
        return records;
    }

    // Writes bytes to the socket directly, below TLS.
    void send_raw(const uint8_t* data, std::size_t n) {
        sock_.send_all(std::string_view(reinterpret_cast<const char*>(data), n));
    }

private:
    struct CtxFree { void operator()(SSL_CTX* p) const { SSL_CTX_free(p); } };
    struct SslFree { void operator()(SSL* p) const { SSL_free(p); } };
    std::unique_ptr<SSL_CTX, CtxFree> ctx_;
    RawSocket sock_;
    std::unique_ptr<SSL, SslFree> ssl_;  // destroyed before the socket
};

// A TLS server driven by OpenSSL directly, to see record boundaries that
// TcpTlsTransport's reader hides. Blocking I/O; accept_one() and
// read_one_record() run on a worker thread, so they throw instead of using
// Catch2 assertions.
class RawTlsServer {
public:
    // A non-zero @p rcvbuf sets the accepted connection's SO_RCVBUF.
    explicit RawTlsServer(const EphemeralCert& ec, int rcvbuf = 0)
        : listener_(8, rcvbuf), ctx_(SSL_CTX_new(TLS_server_method())) {
        REQUIRE(ctx_ != nullptr);
        REQUIRE(SSL_CTX_use_certificate_chain_file(ctx_.get(), ec.cert.c_str()) == 1);
        REQUIRE(SSL_CTX_use_PrivateKey_file(ctx_.get(), ec.key.c_str(), SSL_FILETYPE_PEM) == 1);
        SSL_CTX_set_num_tickets(ctx_.get(), 0);
    }

    uint16_t port() const { return listener_.port(); }

    void accept_one() {
        conn_ = listener_.accept_within(10s);
        if (!conn_.valid()) throw std::runtime_error("no client connected");
        ssl_.reset(SSL_new(ctx_.get()));
        if (!ssl_ || SSL_set_fd(ssl_.get(), static_cast<int>(conn_.get())) != 1 ||
            SSL_accept(ssl_.get()) != 1) {
            throw std::runtime_error("TLS handshake failed");
        }
    }

    // OpenSSL hands out at most one record per SSL_read.
    Bytes read_one_record() {
        Bytes buf(64 * 1024);
        size_t n = 0;
        if (SSL_read_ex(ssl_.get(), buf.data(), buf.size(), &n) != 1) {
            throw std::runtime_error("SSL_read failed");
        }
        buf.resize(n);
        return buf;
    }

    // After accept_one(): reads up to @p chunk bytes of the raw (still
    // encrypted) stream every @p every, until @p stop is set or the peer
    // goes away. A reader that keeps a sender going without ever leaving
    // it idle for long.
    void drain_slowly(std::size_t chunk, std::chrono::milliseconds every,
                      const std::atomic<bool>& stop) {
        std::vector<char> buf(chunk);
        while (!stop) {
            std::this_thread::sleep_for(every);
            if (!raw_wait_readable(conn_.get(), std::chrono::milliseconds(0))) continue;
            if (::recv(conn_.get(), buf.data(), static_cast<int>(buf.size()), 0) <= 0) return;
        }
    }

private:
    struct CtxFree { void operator()(SSL_CTX* p) const { SSL_CTX_free(p); } };
    struct SslFree { void operator()(SSL* p) const { SSL_free(p); } };
    RawListener listener_;
    std::unique_ptr<SSL_CTX, CtxFree> ctx_;
    RawSocket conn_;
    std::unique_ptr<SSL, SslFree> ssl_;  // destroyed before the socket
};

int nodelay_of(raw_handle h) {
    int value = 0;
    socklen_t len = sizeof(value);
    REQUIRE(::getsockopt(h, IPPROTO_TCP, TCP_NODELAY,
                         reinterpret_cast<char*>(&value), &len) == 0);
    return value != 0 ? 1 : 0;
}

TlsConfig server_config(const EphemeralCert& ec) {
    TlsConfig cfg;
    cfg.cert_pem_path = ec.cert;
    cfg.key_pem_path = ec.key;
    return cfg;
}

// The client side of the loopback tests: it verifies the server, trusting
// the self-signed test certificate as its CA.
TlsConfig client_config(const EphemeralCert& ec) {
    TlsConfig cfg;
    cfg.ca_pem_path = ec.cert;
    return cfg;
}

// Sends one DATA frame from a fresh client connecting to @p host and returns
// once @p acceptor delivered it: proof that the acceptor serves clients.
void expect_acceptor_serves(TlsAcceptor& acceptor, const EphemeralCert& ec,
                            const std::string& host = "127.0.0.1") {
    const uint16_t port = acceptor.local_port();
    std::future<Bytes> server;
    AcceptUnblocker unblock(port);
    // Worker threads report through the future; Catch2 assertions stay on
    // the test's own thread.
    server = std::async(std::launch::async, [&acceptor] {
        Session sess(11, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        auto f = srv.receive_blocking();
        if (!f || !f->data) throw std::runtime_error("no DATA frame arrived");
        return std::move(f->data->ciphertext);
    });
    Session client_sess(12, FeatureSet{});
    TcpTlsTransport client(client_sess, host, port, client_config(ec));
    client.send(client_sess.make_data({}, Bytes{7, 7, 7}));
    REQUIRE(server.wait_for(10s) == std::future_status::ready);
    unblock.dismiss();
    CHECK(server.get() == Bytes{7, 7, 7});
}

// Connects a client configured by @p cfg to @p host on @p acceptor's port.
// Returns the client's TlsConnectionError message, or "" if its handshake
// succeeded. The server side's outcome is not checked.
std::string client_handshake_error(TlsAcceptor& acceptor, const std::string& host,
                                   const TlsConfig& cfg) {
    std::future<void> server;
    AcceptUnblocker unblock(acceptor.local_port());
    server = std::async(std::launch::async, [&acceptor] {
        try {
            Session sess(1, FeatureSet{});
            TcpTlsTransport srv = acceptor.accept(sess);
            (void)srv.receive_blocking();  // until the client hangs up
        } catch (const std::exception&) {
            // A client that rejects the server aborts the handshake.
        }
    });
    std::string error;
    try {
        Session sess(2, FeatureSet{});
        TcpTlsTransport client(sess, host, acceptor.local_port(), cfg);
    } catch (const TlsConnectionError& e) {
        error = e.what();
    }
    REQUIRE(server.wait_for(10s) == std::future_status::ready);
    unblock.dismiss();
    return error;
}

} // namespace

TEST_CASE("TcpTlsTransport plain TLS 1.3 loopback delivers a frame",
          "[transport][tls]") {
    EphemeralCert ec;

    TlsConfig server_cfg;
    server_cfg.cert_pem_path = ec.cert;
    server_cfg.key_pem_path  = ec.key;

    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    uint16_t port = acceptor.local_port();
    REQUIRE(port != 0);

    Session server_sess(/*id=*/1, FeatureSet{});
    Session client_sess(/*id=*/2, FeatureSet{});

    Bytes received_aad, received_ct;
    auto server_future = std::async(std::launch::async, [&] {
        TcpTlsTransport srv = acceptor.accept(server_sess);
        auto f = srv.receive_blocking();
        REQUIRE(f.has_value());
        REQUIRE(static_cast<FrameType>(f->header.type) == FrameType::DATA);
        received_aad = f->data->aad;
        received_ct  = f->data->ciphertext;
    });

    TlsConfig client_cfg;
    client_cfg.ca_pem_path = ec.cert;  // verify the server (IP SAN 127.0.0.1)
    TcpTlsTransport client(client_sess, "127.0.0.1", port, client_cfg);

    Bytes aad = {0xDE, 0xAD};
    Bytes ct  = {0xBE, 0xEF, 0xCA, 0xFE};
    client.send(client_sess.make_data(aad, ct));

    auto status = server_future.wait_for(std::chrono::seconds(10));
    REQUIRE(status == std::future_status::ready);
    server_future.get(); // surfaces any exception or REQUIRE failure

    REQUIRE(received_aad == aad);
    REQUIRE(received_ct == ct);
}

TEST_CASE("TcpTlsTransport mTLS: server requires client cert", "[transport][tls]") {
    EphemeralCert ec; // shared self-signed acts as both server cert and CA

    TlsConfig server_cfg;
    server_cfg.cert_pem_path = ec.cert;
    server_cfg.key_pem_path  = ec.key;
    server_cfg.ca_pem_path   = ec.cert; // trust this self-signed as CA
    server_cfg.require_client_cert = true;

    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    uint16_t port = acceptor.local_port();

    Session server_sess(1, FeatureSet{});
    Session client_sess(2, FeatureSet{});

    auto server_future = std::async(std::launch::async, [&] {
        TcpTlsTransport srv = acceptor.accept(server_sess);
        auto f = srv.receive_blocking();
        REQUIRE(f.has_value());
        REQUIRE(static_cast<FrameType>(f->header.type) == FrameType::DATA);
    });

    TlsConfig client_cfg;
    client_cfg.cert_pem_path = ec.cert; // present client cert (mTLS)
    client_cfg.key_pem_path  = ec.key;
    client_cfg.ca_pem_path   = ec.cert; // and verify the server

    TcpTlsTransport client(client_sess, "127.0.0.1", port, client_cfg);
    client.send(client_sess.make_data({0x01}, {0x02, 0x03}));

    auto status = server_future.wait_for(std::chrono::seconds(10));
    REQUIRE(status == std::future_status::ready);
    server_future.get(); // surfaces any exception or REQUIRE failure
}

TEST_CASE("TcpTlsTransport rejects missing cert files", "[transport][tls]") {
    TlsConfig bad_cfg;
    bad_cfg.cert_pem_path = "/nonexistent/cert.pem";
    bad_cfg.key_pem_path  = "/nonexistent/key.pem";

    REQUIRE_THROWS_AS(TlsAcceptor("127.0.0.1", 0, bad_cfg),
                      std::runtime_error);
}

TEST_CASE("Session::make_data takes moved buffers without copying them",
          "[transport][moves]") {
    Session s(7, FeatureSet{});
    Bytes aad(64, 0xA1);
    Bytes ct(64 * 1024, 0xC7);
    const auto* aad_storage = aad.data();
    const auto* ct_storage  = ct.data();

    Frame f = s.make_data(std::move(aad), std::move(ct));

    REQUIRE(f.data.has_value());
    CHECK(f.data->aad.data() == aad_storage);        // Same heap buffer: moved, not copied.
    CHECK(f.data->ciphertext.data() == ct_storage);
    CHECK(f.data->aad.size() == 64);
    CHECK(f.data->ciphertext.size() == 64 * 1024);
}

TEST_CASE("DATA frames round-trip through serialize_frame / parse_frame",
          "[transport]") {
    using nocturne::transport::parse_frame;
    using nocturne::transport::serialize_frame;

    Session s(9, FeatureSet{});
    const Bytes aad = {0x01, 0x02, 0x03};
    const Bytes ct(70000, 0x5A);
    const Frame sent = s.make_data(aad, ct);

    const Bytes wire = serialize_frame(sent);
    CHECK(wire.size() == wire.capacity());  // Reserved exactly once, no regrowth.
    const Frame got = parse_frame(wire);

    REQUIRE(got.data.has_value());
    CHECK(got.header.seq == sent.header.seq);
    CHECK(got.data->aad == aad);
    CHECK(got.data->ciphertext == ct);
}

TEST_CASE("TcpTlsTransport receive_blocking returns nullopt on clean close",
          "[transport][tls]") {
    EphemeralCert ec;

    TlsConfig server_cfg;
    server_cfg.cert_pem_path = ec.cert;
    server_cfg.key_pem_path  = ec.key;

    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    uint16_t port = acceptor.local_port();

    Session server_sess(1, FeatureSet{});
    Session client_sess(2, FeatureSet{});

    auto server_future = std::async(std::launch::async, [&] {
        TcpTlsTransport srv = acceptor.accept(server_sess);
        auto f = srv.receive_blocking(); // peer closes without sending
        REQUIRE_FALSE(f.has_value());
    });

    {
        TcpTlsTransport client(client_sess, "127.0.0.1", port, client_config(ec));
        // explicit close on scope exit triggers SSL_shutdown
    }

    auto status = server_future.wait_for(std::chrono::seconds(10));
    REQUIRE(status == std::future_status::ready);
    server_future.get(); // surfaces any exception or REQUIRE failure
}

TEST_CASE("TcpTlsTransport closes its socket when the client handshake fails",
          "[transport][tls]") {
    // Declared first, destroyed last: closing the listener and the accepted
    // socket below unblocks the client even if a check fails early.
    std::future<void> client_future;
    RawListener server;  // answers the ClientHello with bytes that are not TLS
    const uint16_t port = server.port();

    client_future = std::async(std::launch::async, [port] {
        Session client_sess(2, FeatureSet{});
        TlsConfig client_cfg;
        TcpTlsTransport client(client_sess, "127.0.0.1", port, client_cfg);
    });

    RawSocket conn = server.accept_within(std::chrono::seconds(10));
    REQUIRE(conn.valid());
    REQUIRE(conn.recv_some(std::chrono::seconds(10)) > 0);  // the ClientHello
    conn.send_all("HTTP/1.1 400 Bad Request\r\n\r\n");

    REQUIRE(client_future.wait_for(std::chrono::seconds(10)) ==
            std::future_status::ready);
    REQUIRE_THROWS_AS(client_future.get(), std::runtime_error);

    // The failed constructor must have closed its socket, so this end sees
    // EOF or a reset. A leaked descriptor keeps the connection open.
    CHECK(conn.wait_peer_closed(std::chrono::seconds(3)));
}

TEST_CASE("TlsAcceptor gives up on a client that never sends a ClientHello",
          "[transport][tls][timeout]") {
    EphemeralCert ec;
    TlsConfig server_cfg = server_config(ec);
    server_cfg.handshake_timeout = 300ms;
    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    const uint16_t port = acceptor.local_port();

    std::future<void> server;
    RawSocket silent;  // destroyed before `server`
    Session server_sess(1, FeatureSet{});
    server = std::async(std::launch::async,
                        [&] { (void)acceptor.accept(server_sess); });
    // Taken before the connect, so the server's deadline (which starts once
    // the connection exists) cannot start earlier than this.
    const auto start = std::chrono::steady_clock::now();
    silent = RawSocket::connect_loopback(port);  // connects, then says nothing
    const bool finished = server.wait_for(5s) == std::future_status::ready;
    const auto elapsed = std::chrono::steady_clock::now() - start;
    if (!finished) silent.close();  // without a timeout only this ends the handshake
    REQUIRE(finished);
    CHECK_THROWS_AS(server.get(), TlsTimeoutError);
    CHECK(elapsed >= 250ms);

    // The silent client did not take the acceptor down.
    expect_acceptor_serves(acceptor, ec);
}

TEST_CASE("TlsAcceptor rejects a client that does not speak TLS and keeps serving",
          "[transport][tls]") {
    EphemeralCert ec;
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    const uint16_t port = acceptor.local_port();

    std::future<void> server;
    RawSocket http;  // destroyed before `server`
    Session server_sess(1, FeatureSet{});
    server = std::async(std::launch::async,
                        [&] { (void)acceptor.accept(server_sess); });
    http = RawSocket::connect_loopback(port);
    http.send_all("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    const bool finished = server.wait_for(5s) == std::future_status::ready;
    if (!finished) http.close();
    REQUIRE(finished);
    try {
        server.get();
        FAIL("accept() returned a transport for a client that does not speak TLS");
    } catch (const TlsTimeoutError& e) {
        FAIL("expected a handshake failure, not a timeout: " << e.what());
    } catch (const TlsConnectionError& e) {
        INFO(e.what());
        CHECK(std::string(e.what()).find("127.0.0.1") != std::string::npos);  // names the client
    }
    // The acceptor has already closed its end of the rejected connection.
    CHECK(http.wait_peer_closed(3s));

    expect_acceptor_serves(acceptor, ec);
}

TEST_CASE("receive_blocking times out on an idle peer and stays usable",
          "[transport][tls][timeout]") {
    EphemeralCert ec;
    TlsConfig server_cfg = server_config(ec);
    server_cfg.io_timeout = 300ms;
    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    const uint16_t port = acceptor.local_port();

    struct Outcome {
        bool timed_out = false;
        bool open_after = false;
        std::chrono::steady_clock::duration waited{};
        Bytes later;
    };
    std::promise<void> gave_up;  // the server's first receive has returned
    std::future<void> gave_up_seen = gave_up.get_future();
    std::future<Outcome> server;
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&] {
        Outcome r;
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        const auto start = std::chrono::steady_clock::now();
        try {
            (void)srv.receive_blocking();
        } catch (const TlsTimeoutError&) {
            r.timed_out = true;
        }
        r.waited = std::chrono::steady_clock::now() - start;
        r.open_after = srv.is_open();
        gave_up.set_value();
        if (r.timed_out && r.open_after) {
            auto f = srv.receive_blocking();  // the frame sent after the timeout
            if (f && f->data) r.later = std::move(f->data->ciphertext);
        }
        return r;
    });

    Session client_sess(2, FeatureSet{});
    TcpTlsTransport client(client_sess, "127.0.0.1", port, client_config(ec));
    if (gave_up_seen.wait_for(5s) == std::future_status::ready) {
        client.send(client_sess.make_data({}, Bytes{4, 2}));
    } else {
        client.close();  // without a timeout only this ends the receive
    }
    REQUIRE(server.wait_for(5s) == std::future_status::ready);
    unblock.dismiss();
    const Outcome r = server.get();
    CHECK(r.timed_out);
    CHECK(r.waited >= 250ms);
    CHECK(r.open_after);
    CHECK(r.later == Bytes{4, 2});
}

TEST_CASE("a frame that stalls part-way times out and closes the transport",
          "[transport][tls][timeout]") {
    EphemeralCert ec;
    TlsConfig server_cfg = server_config(ec);
    server_cfg.io_timeout = 300ms;
    server_cfg.frame_timeout = 300ms;
    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    const uint16_t port = acceptor.local_port();

    struct Outcome {
        bool timed_out = false;
        bool open_after = true;
        std::string error;
    };
    std::future<Outcome> server;
    std::optional<RawTlsClient> client;  // destroyed before `server`
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&acceptor] {
        Outcome r;
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        try {
            (void)srv.receive_blocking();
        } catch (const TlsTimeoutError& e) {
            r.timed_out = true;
            r.error = e.what();
        } catch (const std::exception& e) {
            r.error = e.what();
        }
        r.open_after = srv.is_open();
        return r;
    });
    client.emplace(port);
    client->write(Bytes{0, 0, 0, 100, 0x02, 0x00});  // "100 bytes follow", then 2
    const bool finished = server.wait_for(5s) == std::future_status::ready;
    if (!finished) client.reset();  // without a timeout only this ends the receive
    REQUIRE(finished);
    unblock.dismiss();
    const Outcome r = server.get();
    INFO(r.error);
    CHECK(r.timed_out);
    CHECK_FALSE(r.open_after);
}

TEST_CASE("TLS record bytes that carry no frame data do not stretch the wait for a frame",
          "[transport][tls][timeout]") {
    // OpenSSL hands out nothing of a TLS record until all of it is in.
    // Every trickled byte of one used to restart io_timeout, so a peer held
    // receive_blocking() as long as it liked (Review TLS-1 / XC-1).
    using nocturne::transport::serialize_frame;
    EphemeralCert ec;
    TlsConfig server_cfg = server_config(ec);
    server_cfg.io_timeout = 300ms;
    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    const uint16_t port = acceptor.local_port();

    struct Outcome {
        bool timed_out = false;
        bool open_after = false;
        std::chrono::steady_clock::duration waited{};
        Bytes later;
    };
    std::promise<void> gave_up;  // the server's first receive has returned
    std::future<void> gave_up_seen = gave_up.get_future();
    std::future<Outcome> server;
    std::optional<RawTlsClient> client;  // destroyed before `server`
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&] {
        Outcome r;
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        const auto start = std::chrono::steady_clock::now();
        try {
            (void)srv.receive_blocking();
        } catch (const TlsTimeoutError&) {
            r.timed_out = true;
        }
        r.waited = std::chrono::steady_clock::now() - start;
        r.open_after = srv.is_open();
        gave_up.set_value();
        if (r.timed_out && r.open_after) {
            auto f = srv.receive_blocking();  // the record, completed after the timeout
            if (f && f->data) r.later = std::move(f->data->ciphertext);
        }
        return r;
    });

    client.emplace(port);
    Session client_sess(2, FeatureSet{});
    const Bytes payload(64, 0x42);
    Bytes wire = serialize_frame(client_sess.make_data({}, payload),
                                 TcpTlsTransport::kLengthPrefix);
    wire[3] = static_cast<uint8_t>(wire.size() - TcpTlsTransport::kLengthPrefix);  // < 256
    const Bytes record = client->seal(wire);
    REQUIRE(record.size() > wire.size());  // one record: header, frame, type, tag
    // One byte every 100 ms, the last one held back, until the server gives
    // up: the whole record would take over 10 s this way.
    std::size_t sent = 0;
    while (sent + 1 < record.size() &&
           gave_up_seen.wait_for(100ms) != std::future_status::ready) {
        client->send_raw(record.data() + sent, 1);
        ++sent;
    }
    const bool gave_up_in_time = gave_up_seen.wait_for(5s) == std::future_status::ready;
    client->send_raw(record.data() + sent, record.size() - sent);  // complete the record
    const bool finished = server.wait_for(5s) == std::future_status::ready;
    if (!finished) client.reset();
    REQUIRE(finished);
    unblock.dismiss();
    const Outcome r = server.get();
    CHECK(gave_up_in_time);
    CHECK(r.timed_out);
    CHECK(r.waited >= 250ms);
    CHECK(r.waited < 3s);
    CHECK(r.open_after);         // nothing of the frame was consumed
    CHECK(r.later == payload);   // and the record still decrypts afterwards
}

TEST_CASE("a frame trickled in byte by byte must still be complete within frame_timeout",
          "[transport][tls][timeout]") {
    // One frame byte per TLS record, each well inside the idle limit, used
    // to keep a single receive_blocking() going for as long as the peer
    // liked (Review TLS-1 / XC-1).
    using nocturne::transport::serialize_frame;
    EphemeralCert ec;
    TlsConfig server_cfg = server_config(ec);
    server_cfg.io_timeout = 5s;
    server_cfg.frame_timeout = 300ms;
    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    const uint16_t port = acceptor.local_port();

    struct Outcome {
        bool timed_out = false;
        bool open_after = true;
        std::chrono::steady_clock::duration waited{};
        std::string error;
    };
    std::future<Outcome> server;
    std::optional<RawTlsClient> client;  // destroyed before `server`
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&acceptor] {
        Outcome r;
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        const auto start = std::chrono::steady_clock::now();
        try {
            (void)srv.receive_blocking();
        } catch (const TlsTimeoutError& e) {
            r.timed_out = true;
            r.error = e.what();
        } catch (const std::exception& e) {
            r.error = e.what();
        }
        r.waited = std::chrono::steady_clock::now() - start;
        r.open_after = srv.is_open();
        return r;
    });

    client.emplace(port);
    Session client_sess(2, FeatureSet{});
    Bytes wire = serialize_frame(client_sess.make_data({}, Bytes(64, 0x42)),
                                 TcpTlsTransport::kLengthPrefix);
    wire[3] = static_cast<uint8_t>(wire.size() - TcpTlsTransport::kLengthPrefix);  // < 256
    // 90 bytes, one every 100 ms: about 9 s if the server waited for all.
    for (std::size_t i = 0;
         i < wire.size() && server.wait_for(100ms) != std::future_status::ready; ++i) {
        if (!client->try_write(Bytes{wire[i]})) break;  // the server hung up
    }
    const bool finished = server.wait_for(5s) == std::future_status::ready;
    if (!finished) client.reset();
    REQUIRE(finished);
    unblock.dismiss();
    const Outcome r = server.get();
    INFO(r.error);
    CHECK(r.timed_out);
    CHECK(r.waited >= 250ms);
    CHECK(r.waited < 3s);
    CHECK_FALSE(r.open_after);  // mid-frame: the stream position is lost
}

TEST_CASE("send() must write a whole frame within frame_timeout however slowly the peer reads",
          "[transport][tls][timeout]") {
    // Each bit the peer read used to restart the wait, so a reader that
    // took a little every few milliseconds held send() for as long as it
    // liked (Review TLS-1).
    EphemeralCert ec;
    RawTlsServer server(ec, /*rcvbuf=*/8 * 1024);  // outlives the worker that uses it
    std::atomic<bool> stop{false};
    std::future<void> reader;  // the client below is gone before it
    reader = std::async(std::launch::async, [&server, &stop] {
        server.accept_one();
        server.drain_slowly(4 * 1024, 20ms, stop);  // about 200 KiB/s, never idle
    });

    TlsConfig cfg = client_config(ec);
    cfg.io_timeout = 300ms;
    cfg.frame_timeout = 300ms;
    Session sess(2, FeatureSet{});
    std::optional<TcpTlsTransport> client;
    client.emplace(sess, "127.0.0.1", server.port(), cfg);
    int small = 8 * 1024;  // so the kernel cannot take the frame off its hands
    REQUIRE(::setsockopt(client->native_handle(), SOL_SOCKET, SO_SNDBUF,
                         reinterpret_cast<const char*>(&small), sizeof(small)) == 0);
    bool timed_out = false;
    std::string error;
    const auto start = std::chrono::steady_clock::now();
    try {
        // 2 MiB at that pace: about 10 s.
        client->send(sess.make_data({}, Bytes(TcpTlsTransport::kMaxPayload, 0x5A)));
    } catch (const TlsTimeoutError& e) {
        timed_out = true;
        error = e.what();
    }
    const auto took = std::chrono::steady_clock::now() - start;
    const bool open_after = client->is_open();
    client.reset();
    stop = true;
    REQUIRE(reader.wait_for(10s) == std::future_status::ready);
    reader.get();
    INFO(error);
    CHECK(timed_out);
    CHECK(took >= 250ms);
    CHECK(took < 3s);
    CHECK_FALSE(open_after);
}

TEST_CASE("connection_timeout ends a connection that keeps sending valid frames",
          "[transport][tls][timeout]") {
    // A frame now and then, each well inside every per-frame limit, used to
    // keep a connection, and with it tls-recv, busy forever (Review XC-1).
    EphemeralCert ec;
    TlsConfig server_cfg = server_config(ec);
    server_cfg.connection_timeout = 600ms;
    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    const uint16_t port = acceptor.local_port();

    struct Outcome {
        int frames = 0;
        bool timed_out = false;
        bool open_after = true;
        std::chrono::steady_clock::duration lasted{};
        std::string error;
    };
    std::future<Outcome> server;
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&acceptor] {
        Outcome r;
        Session sess(1, FeatureSet{});
        // Taken before accept(): the limit starts once the client is in.
        const auto start = std::chrono::steady_clock::now();
        TcpTlsTransport srv = acceptor.accept(sess);
        try {
            while (srv.receive_blocking()) ++r.frames;
        } catch (const TlsTimeoutError& e) {
            r.timed_out = true;
            r.error = e.what();
        } catch (const std::exception& e) {
            r.error = e.what();
        }
        r.lasted = std::chrono::steady_clock::now() - start;
        r.open_after = srv.is_open();
        return r;
    });

    Session client_sess(2, FeatureSet{});
    TcpTlsTransport client(client_sess, "127.0.0.1", port, client_config(ec));
    const auto give_up = std::chrono::steady_clock::now() + 5s;  // no limit at all
    try {
        // An ACK every 100 ms, far inside io_timeout and frame_timeout.
        while (server.wait_for(100ms) != std::future_status::ready &&
               std::chrono::steady_clock::now() < give_up) {
            client.send(client_sess.make_ack(0));
        }
    } catch (const TlsConnectionError&) {
        // The server hung up between two checks.
    }
    client.close();
    REQUIRE(server.wait_for(5s) == std::future_status::ready);
    unblock.dismiss();
    const Outcome r = server.get();
    INFO(r.error);
    CHECK(r.timed_out);
    CHECK(r.error.find("connection time limit") != std::string::npos);
    CHECK(r.frames >= 1);
    CHECK(r.lasted >= 550ms);
    CHECK(r.lasted < 3s);
    CHECK_FALSE(r.open_after);
}

TEST_CASE("connection_timeout also cuts the handshake short",
          "[transport][tls][timeout]") {
    // tls-recv relies on it: its connection limit is shorter than the 10 s
    // handshake limit, so a client that never finishes the handshake is
    // dropped by the connection limit.
    EphemeralCert ec;
    TlsConfig server_cfg = server_config(ec);
    server_cfg.handshake_timeout = 10s;
    server_cfg.connection_timeout = 300ms;
    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    const uint16_t port = acceptor.local_port();

    std::future<void> server;
    RawSocket silent;  // destroyed before `server`
    Session server_sess(1, FeatureSet{});
    server = std::async(std::launch::async, [&] { (void)acceptor.accept(server_sess); });
    // Taken before the connect, so the limit cannot start earlier than this.
    const auto start = std::chrono::steady_clock::now();
    silent = RawSocket::connect_loopback(port);  // connects, then says nothing
    const bool finished = server.wait_for(5s) == std::future_status::ready;
    const auto elapsed = std::chrono::steady_clock::now() - start;
    if (!finished) silent.close();  // only this ends a 10 s handshake early
    REQUIRE(finished);
    try {
        server.get();
        FAIL("accept() returned a transport for a client that sent nothing");
    } catch (const TlsTimeoutError& e) {
        INFO(e.what());
        CHECK(std::string(e.what()).find("connection time limit") != std::string::npos);
    }
    CHECK(elapsed >= 250ms);
    CHECK(elapsed < 3s);
    expect_acceptor_serves(acceptor, ec);
}

TEST_CASE("receive_blocking refuses a frame length over the cap before reading the frame",
          "[transport][tls]") {
    // The cap is one packet in a DATA frame. It was 16 MiB, eight times the
    // largest packet, and a declared length within it was allocated in full
    // before any of the frame arrived (Review TLS-2).
    CHECK(TcpTlsTransport::kMaxFrameSize == TcpTlsTransport::kMaxPayload + 22);
    EphemeralCert ec;
    TlsConfig server_cfg = server_config(ec);
    server_cfg.io_timeout = 5s;  // the refusal must not wait for the frame
    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    const uint16_t port = acceptor.local_port();

    struct Outcome {
        bool refused = false;
        bool timed_out = false;
        bool open_after = true;
        std::chrono::steady_clock::duration waited{};
        std::string error;
    };
    std::future<Outcome> server;
    std::optional<RawTlsClient> client;  // destroyed before `server`
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&acceptor] {
        Outcome r;
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        const auto start = std::chrono::steady_clock::now();
        try {
            (void)srv.receive_blocking();
        } catch (const TlsTimeoutError& e) {
            r.timed_out = true;
            r.error = e.what();
        } catch (const TlsConnectionError& e) {
            r.refused = true;
            r.error = e.what();
        } catch (const std::exception& e) {
            r.error = e.what();
        }
        r.waited = std::chrono::steady_clock::now() - start;
        r.open_after = srv.is_open();
        return r;
    });
    client.emplace(port);
    // One byte more than a whole packet in a DATA frame: kMaxFrameSize + 1.
    const std::size_t len = TcpTlsTransport::kMaxPayload + 22 + 1;
    client->write(Bytes{static_cast<uint8_t>(len >> 24), static_cast<uint8_t>(len >> 16),
                        static_cast<uint8_t>(len >> 8), static_cast<uint8_t>(len)});
    const bool finished = server.wait_for(10s) == std::future_status::ready;
    if (!finished) client.reset();  // only this ends a receive without a limit
    REQUIRE(finished);
    unblock.dismiss();
    const Outcome r = server.get();
    INFO(r.error);
    CHECK(r.refused);
    CHECK_FALSE(r.timed_out);
    CHECK(r.waited < 3s);  // at once, not after waiting for the frame
    CHECK_FALSE(r.open_after);
    CHECK(r.error.find("cap") != std::string::npos);
}

TEST_CASE("a malformed frame closes the transport with TlsConnectionError",
          "[transport][tls]") {
    EphemeralCert ec;
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    const uint16_t port = acceptor.local_port();

    struct Outcome {
        bool connection_error = false;
        bool open_after = true;
        std::string error;
    };
    std::future<Outcome> server;
    std::optional<RawTlsClient> client;  // destroyed before `server`
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&acceptor] {
        Outcome r;
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        try {
            (void)srv.receive_blocking();
        } catch (const TlsConnectionError& e) {
            r.connection_error = true;
            r.error = e.what();
        } catch (const std::exception& e) {
            r.error = e.what();
        }
        r.open_after = srv.is_open();
        return r;
    });
    client.emplace(port);
    client->write(Bytes{0, 0, 0, 3, 0xFF, 0xFF, 0xFF});  // complete, but too short to parse
    REQUIRE(server.wait_for(5s) == std::future_status::ready);
    unblock.dismiss();
    const Outcome r = server.get();
    INFO(r.error);
    CHECK(r.connection_error);
    CHECK_FALSE(r.open_after);
}

TEST_CASE("TcpTlsTransport gives up a connect after connect_timeout",
          "[transport][tls][timeout]") {
    // A listener that never accepts, with a full accept queue: later
    // connects get no answer (Linux drops the SYN; Windows refuses only
    // after about 2 s of retries).
    RawListener listener(/*backlog=*/1);
    std::vector<RawSocket> queued;
    while (queued.size() < 64) {
        RawSocket s = connect_loopback_within(listener.port(), 500ms);
        if (!s.valid()) break;  // still pending: the queue is full
        queued.push_back(std::move(s));
    }
    if (queued.size() == 64) SKIP("the accept queue did not fill up");

    TlsConfig cfg;
    cfg.connect_timeout = 300ms;
    Session sess(2, FeatureSet{});
    const auto start = std::chrono::steady_clock::now();
    // A refusal (Windows, after ~2 s) would be a plain TlsConnectionError.
    CHECK_THROWS_AS(TcpTlsTransport(sess, "127.0.0.1", listener.port(), cfg),
                    TlsTimeoutError);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    CHECK(elapsed >= 250ms);
    CHECK(elapsed < 5s);  // without a limit Linux keeps retrying for ~2 minutes
}

TEST_CASE("TcpTlsTransport carries multi-megabyte frames both ways",
          "[transport][tls]") {
    EphemeralCert ec;
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    const uint16_t port = acceptor.local_port();
    // Larger than the socket buffers, so both ends go through WANT_WRITE /
    // WANT_READ waits on their non-blocking sockets. Up is the largest
    // payload a frame may carry.
    const Bytes up(TcpTlsTransport::kMaxPayload, 0xA5);
    const Bytes down(TcpTlsTransport::kMaxPayload / 2 + 3, 0x5A);

    std::future<Bytes> server;
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&] {
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        auto f = srv.receive_blocking();
        if (!f || !f->data) throw std::runtime_error("no DATA frame arrived");
        srv.send(sess.make_data({}, down));
        return std::move(f->data->ciphertext);
    });

    Session client_sess(2, FeatureSet{});
    TcpTlsTransport client(client_sess, "127.0.0.1", port, client_config(ec));
    client.send(client_sess.make_data({}, up));
    auto back = client.receive_blocking();
    REQUIRE(server.wait_for(10s) == std::future_status::ready);
    unblock.dismiss();
    CHECK(server.get() == up);
    REQUIRE(back.has_value());
    REQUIRE(back->data.has_value());
    CHECK(back->data->ciphertext == down);
}

TEST_CASE("serialize_frame leaves headroom for a transport header",
          "[transport]") {
    using nocturne::transport::serialize_frame;

    Session s(9, FeatureSet{});
    const Frame f = s.make_data(Bytes{1, 2, 3}, Bytes(70000, 0x5A));
    const Bytes plain = serialize_frame(f);
    const Bytes wire = serialize_frame(f, 4);

    CHECK(wire.size() == wire.capacity());  // allocated once, no regrowth
    REQUIRE(wire.size() == plain.size() + 4);
    CHECK(Bytes(wire.begin(), wire.begin() + 4) == Bytes(4, 0));
    CHECK(Bytes(wire.begin() + 4, wire.end()) == plain);
}

TEST_CASE("TcpTlsTransport::send puts a whole frame into one TLS record",
          "[transport][tls]") {
    using nocturne::transport::serialize_frame;

    EphemeralCert ec;
    RawTlsServer server(ec);         // outlives the worker that uses it
    std::future<Bytes> first_record;  // the client below closes before it
    first_record = std::async(std::launch::async, [&server] {
        server.accept_one();
        return server.read_one_record();
    });

    Session sess(2, FeatureSet{});
    TcpTlsTransport client(sess, "127.0.0.1", server.port(), client_config(ec));
    const Frame f = sess.make_data(Bytes{0xAA}, Bytes(1000, 0xBB));
    const uint64_t seq = client.send(f);
    CHECK(seq == 1);

    REQUIRE(first_record.wait_for(10s) == std::future_status::ready);
    const Bytes record = first_record.get();
    Frame numbered = f;  // send() gives the frame its number as it writes it
    numbered.header.seq = seq;
    const Bytes body = serialize_frame(numbered);
    // Two SSL_writes used to put the 4-byte length into a record of its own.
    REQUIRE(record.size() == 4 + body.size());
    const Bytes length_prefix{0, 0, static_cast<uint8_t>(body.size() >> 8),
                              static_cast<uint8_t>(body.size() & 0xFF)};
    CHECK(Bytes(record.begin(), record.begin() + 4) == length_prefix);
    CHECK(Bytes(record.begin() + 4, record.end()) == body);
}

TEST_CASE("frames kept for a retry parse back over TCP too", "[transport][tls]") {
    // send() handed the retry queue the bytes as they went on the wire,
    // length prefix included, so due_retries() output did not parse
    // (Review TLS-5). The queue keeps the serialized frame, under the number
    // send() gave it, and resend() writes it again unchanged: a send() would
    // number it anew (NKX014-R1).
    using nocturne::transport::parse_frame;
    using nocturne::transport::serialize_frame;
    EphemeralCert ec;
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    const uint16_t port = acceptor.local_port();

    std::future<std::vector<Frame>> server;
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&acceptor] {
        std::vector<Frame> got;
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        while (auto f = srv.receive_blocking()) got.push_back(std::move(*f));
        return got;
    });

    const Bytes aad{0xAA};
    const Bytes ct{1, 2, 3};
    Session sess(2, FeatureSet{});
    TcpTlsTransport client(sess, "127.0.0.1", port, client_config(ec));
    const uint64_t seq = client.send(sess.make_data(aad, ct));
    CHECK(seq == 1);
    const std::vector<Bytes> due = sess.due_retries(std::chrono::milliseconds(0));
    REQUIRE(due.size() == 1);
    const Frame kept = parse_frame(due[0]);  // no length prefix: it parses
    CHECK(kept.header.seq == seq);
    CHECK(due[0] == serialize_frame(kept));  // what MemoryTransport keeps
    client.resend(due[0]);                   // what MemoryTransport::pump_retries() does
    client.close();

    REQUIRE(server.wait_for(10s) == std::future_status::ready);
    unblock.dismiss();
    const std::vector<Frame> got = server.get();
    REQUIRE(got.size() == 2);  // the frame, then its retransmission
    for (const Frame& g : got) {
        CHECK(g.header.seq == seq);
        REQUIRE(g.data.has_value());
        CHECK(g.data->aad == aad);
        CHECK(g.data->ciphertext == ct);
    }
}

TEST_CASE("TcpTlsTransport disables Nagle on both ends", "[transport][tls]") {
    EphemeralCert ec;
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    const uint16_t port = acceptor.local_port();

    std::future<int> server_nodelay;
    AcceptUnblocker unblock(port);
    server_nodelay = std::async(std::launch::async, [&acceptor] {
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        int value = 0;
        socklen_t len = sizeof(value);
        if (::getsockopt(srv.native_handle(), IPPROTO_TCP, TCP_NODELAY,
                         reinterpret_cast<char*>(&value), &len) != 0) {
            throw std::runtime_error("getsockopt(TCP_NODELAY) failed");
        }
        return value != 0 ? 1 : 0;
    });

    Session sess(2, FeatureSet{});
    TcpTlsTransport client(sess, "127.0.0.1", port, client_config(ec));
    CHECK(nodelay_of(client.native_handle()) == 1);
    REQUIRE(server_nodelay.wait_for(10s) == std::future_status::ready);
    unblock.dismiss();
    CHECK(server_nodelay.get() == 1);
}

TEST_CASE("an oversized DATA frame never leaves the two Sessions out of step",
          "[transport][tls]") {
    // send() refuses a frame over the cap before the frame takes its
    // sequence number (Session::stamp), so nothing reaches the wire, no
    // number is spent and the connection stays usable (NKX014-R1). Before,
    // make_data() had already used the number: the receiver NAKed every
    // later frame (Review TLS-4), and the stopgap was to close the
    // connection.
    CHECK(TcpTlsTransport::fits(0, TcpTlsTransport::kMaxPayload));
    CHECK(TcpTlsTransport::fits(16, TcpTlsTransport::kMaxPayload - 16));
    CHECK_FALSE(TcpTlsTransport::fits(0, TcpTlsTransport::kMaxPayload + 1));
    CHECK_FALSE(TcpTlsTransport::fits(1, TcpTlsTransport::kMaxPayload));
    CHECK_FALSE(TcpTlsTransport::fits(SIZE_MAX, 2));  // no wrap-around

    EphemeralCert ec;
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    const uint16_t port = acceptor.local_port();

    struct Seen {
        std::vector<uint64_t> data_seqs;
        std::vector<FrameType> feedback;
        bool clean_close = false;
        std::string error;
    };
    std::future<Seen> server;
    AcceptUnblocker unblock(port);
    // A receiver driven by its Session, the way tls-recv is.
    server = std::async(std::launch::async, [&acceptor] {
        Seen r;
        try {
            Session sess(1, FeatureSet{});
            TcpTlsTransport srv = acceptor.accept(sess);
            while (auto f = srv.receive_blocking()) {
                const auto result = sess.on_receive(*f);
                if (static_cast<FrameType>(f->header.type) == FrameType::DATA && result.accepted()) {
                    r.data_seqs.push_back(f->header.seq);
                }
                if (result.reply) {
                    r.feedback.push_back(static_cast<FrameType>(result.reply->header.type));
                    srv.send(*result.reply);
                }
            }
            r.clean_close = true;
        } catch (const std::exception& e) {
            r.error = e.what();
        }
        return r;
    });

    Session sess(2, FeatureSet{});
    TcpTlsTransport client(sess, "127.0.0.1", port, client_config(ec));
    Bytes too_big(TcpTlsTransport::kMaxPayload + 1, 0x11);
    CHECK_THROWS_AS(client.send(sess.make_data({}, std::move(too_big))), std::length_error);
    REQUIRE(client.is_open());

    // The next packet goes out as DATA seq 1, and the receiver ACKs it.
    CHECK(client.send(sess.make_data({}, Bytes{1, 2})) == 1);
    auto ack = client.receive_blocking();
    REQUIRE(ack.has_value());
    REQUIRE(static_cast<FrameType>(ack->header.type) == FrameType::ACK);
    REQUIRE(ack->ack.has_value());
    CHECK(ack->ack->ack_seq == 1);
    client.close();

    REQUIRE(server.wait_for(10s) == std::future_status::ready);
    unblock.dismiss();
    const Seen r = server.get();
    INFO(r.error);
    CHECK(r.clean_close);
    CHECK(r.data_seqs == std::vector<uint64_t>{1});
    CHECK(r.feedback == std::vector<FrameType>{FrameType::ACK});  // and no NAK
}

TEST_CASE("TlsAcceptor on every interface accepts IPv4 and IPv6 clients",
          "[transport][tls]") {
    EphemeralCert ec;
    TlsAcceptor acceptor("", 0, server_config(ec));
    INFO("bound to " << acceptor.local_address());
    // IPv4 used to be refused on Windows ("::" with IPV6_V6ONLY on) ...
    expect_acceptor_serves(acceptor, ec, "127.0.0.1");
    if (!ipv6_loopback_available()) {
        WARN("this host has no IPv6 loopback; the IPv6 half is skipped");
        return;
    }
    // ... and IPv6 with glibc, which lists 0.0.0.0 first.
    expect_acceptor_serves(acceptor, ec, "::1");
}

TEST_CASE("TlsAcceptor reports the address it is bound to", "[transport][tls]") {
    EphemeralCert ec;
    TlsAcceptor loopback("127.0.0.1", 0, server_config(ec));
    CHECK(loopback.local_address() ==
          "127.0.0.1:" + std::to_string(loopback.local_port()));

    TlsAcceptor any("", 0, server_config(ec));
    const std::string port = ":" + std::to_string(any.local_port());
    CHECK((any.local_address() == "[::]" + port || any.local_address() == "0.0.0.0" + port));
}

TEST_CASE("no other socket can bind the port a TlsAcceptor listens on",
          "[transport][tls]") {
    // On Windows the listening socket used to set SO_REUSEADDR. Any later
    // socket that set it too, another user's included, could then share
    // the port and take some of its connections, and a socket of the same
    // user could take a specific address under the wildcard listener with
    // no option at all. SO_EXCLUSIVEADDRUSE forbids both (Review TLS-3).
    // POSIX refuses both binds either way.
    EphemeralCert ec;
    TlsAcceptor loopback("127.0.0.1", 0, server_config(ec));
    CHECK_FALSE(can_listen_on_loopback(loopback.local_port(), /*reuse=*/true));

    TlsAcceptor any("", 0, server_config(ec));
    INFO("bound to " << any.local_address());
    CHECK_FALSE(can_listen_on_loopback(any.local_port(), /*reuse=*/false));

    // Both acceptors still serve their clients.
    expect_acceptor_serves(loopback, ec);
    expect_acceptor_serves(any, ec);
}

TEST_CASE("a TlsAcceptor on every interface reports a taken IPv6 wildcard port",
          "[transport][tls]") {
    // Any failure on [::] used to fall back to 0.0.0.0: the acceptor then
    // listened on IPv4 alone while IPv6 clients reached whoever held [::]
    // (Review TLS-12). IPv4 alone is now a fallback only without IPv6.
    if (!ipv6_loopback_available()) SKIP("this host has no IPv6");
    EphemeralCert ec;
    RawSocket holder(::socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));  // [::], IPv6 only
    REQUIRE(holder.valid());
    int v6only = 1;
    REQUIRE(::setsockopt(holder.get(), IPPROTO_IPV6, IPV6_V6ONLY,
                         reinterpret_cast<const char*>(&v6only), sizeof(v6only)) == 0);
    sockaddr_in6 a{};  // all zero: [::], an ephemeral port
    a.sin6_family = AF_INET6;
    REQUIRE(::bind(holder.get(), reinterpret_cast<const sockaddr*>(&a), sizeof(a)) == 0);
    REQUIRE(::listen(holder.get(), 1) == 0);
    socklen_t len = sizeof(a);
    REQUIRE(::getsockname(holder.get(), reinterpret_cast<sockaddr*>(&a), &len) == 0);
    const uint16_t port = ntohs(a.sin6_port);

    try {
        TlsAcceptor acceptor("", port, server_config(ec));
        FAIL("listened on " << acceptor.local_address() << " although [::]:" << port
                            << " is taken");
    } catch (const std::runtime_error& e) {
        INFO(e.what());
        CHECK(std::string(e.what()).find("[::]:" + std::to_string(port)) != std::string::npos);
    }
}

TEST_CASE("accept() tells a per-connection error from a shortage and from a fatal one",
          "[transport][tls]") {
    // A shortage of descriptors or buffers leaves the listening socket
    // intact; it used to be reported as a failed listening socket, which
    // the contract tells servers to stop on (Review TLS-9).
    namespace detail = nocturne::transport::tls::detail;
#ifdef _WIN32
    for (const int e : {WSAEMFILE, WSAENOBUFS}) {
        CHECK(detail::accept_error_is_exhaustion(e));
        CHECK_FALSE(detail::accept_error_is_transient(e));
    }
    CHECK(detail::accept_error_is_transient(WSAECONNRESET));
    CHECK_FALSE(detail::accept_error_is_transient(WSAENOTSOCK));
    CHECK_FALSE(detail::accept_error_is_exhaustion(WSAENOTSOCK));
#else
    for (const int e : {EMFILE, ENFILE, ENOBUFS, ENOMEM}) {
        CHECK(detail::accept_error_is_exhaustion(e));
        CHECK_FALSE(detail::accept_error_is_transient(e));
    }
    // accept(2), "Error handling": network errors of the new connection.
    for (const int e : {EINTR, ECONNABORTED, EPROTO, ENETDOWN, ENOPROTOOPT, EHOSTUNREACH,
                        EOPNOTSUPP, ENETUNREACH}) {
        CHECK(detail::accept_error_is_transient(e));
    }
    CHECK_FALSE(detail::accept_error_is_transient(EBADF));
    CHECK_FALSE(detail::accept_error_is_exhaustion(EBADF));
#endif
}

#ifndef _WIN32
TEST_CASE("TlsAcceptor pauses and keeps listening when accept() runs out of descriptors",
          "[transport][tls]") {
    EphemeralCert ec;
    TlsConfig server_cfg = server_config(ec);
    server_cfg.handshake_timeout = 2s;  // bounds the hung-up client below
    TlsAcceptor acceptor("127.0.0.1", 0, server_cfg);
    // A client waits in the accept queue while the descriptors are gone.
    RawSocket queued = RawSocket::connect_loopback(acceptor.local_port());

    bool busy = false;
    std::string error;
    std::chrono::steady_clock::duration took{};
    std::exception_ptr failure;
    {
        DescriptorExhaustion no_descriptors(queued.get());
        if (!no_descriptors.exhausted()) SKIP("could not use up the descriptors");
        Session sess(1, FeatureSet{});
        const auto start = std::chrono::steady_clock::now();
        // Only capture the exception here. Calling e.what() while no
        // descriptor is free trips UBSan's vptr check: it tests the vtable
        // pointer through a pipe, which cannot be opened, reports a false
        // "not an object of type std::runtime_error" and then aborts while
        // writing the report. Inspect it once the descriptors are back.
        try {
            (void)acceptor.accept(sess);
        } catch (...) {
            failure = std::current_exception();
        }
        took = std::chrono::steady_clock::now() - start;
    }  // the descriptors are back
    if (failure) {
        try {
            std::rethrow_exception(failure);
        } catch (const TlsAcceptorBusy& e) {
            busy = true;
            error = e.what();
        } catch (const std::exception& e) {
            error = e.what();
        }
    }
    INFO(error);
    CHECK(busy);  // a TlsConnectionError: "log it and accept again"
    CHECK(took >= TlsAcceptor::kBusyBackoff * 9 / 10);  // paused, so no busy loop

    // The queued client was not lost: once it hangs up, accept() reports
    // that one client, and the acceptor serves the next.
    queued.close();
    {
        Session sess(1, FeatureSet{});
        CHECK_THROWS_AS(acceptor.accept(sess), TlsConnectionError);
    }
    expect_acceptor_serves(acceptor, ec);
}
#endif

TEST_CASE("TcpTlsTransport tries every address a name resolves to",
          "[transport][tls]") {
    // "localhost" resolves to ::1 and 127.0.0.1 on most hosts (Windows lists
    // ::1 first). Only 127.0.0.1 listens here.
    EphemeralCert ec;
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    const uint16_t port = acceptor.local_port();

    std::future<Bytes> server;
    AcceptUnblocker unblock(port);
    server = std::async(std::launch::async, [&acceptor] {
        Session sess(1, FeatureSet{});
        TcpTlsTransport srv = acceptor.accept(sess);
        auto f = srv.receive_blocking();
        if (!f || !f->data) throw std::runtime_error("no DATA frame arrived");
        return std::move(f->data->ciphertext);
    });

    TlsConfig cfg = client_config(ec);
    cfg.connect_timeout = 1s;  // Windows reports a closed port only after ~2 s of retries
    Session sess(2, FeatureSet{});
    TcpTlsTransport client(sess, "localhost", port, cfg);
    client.send(sess.make_data({}, Bytes{9}));
    REQUIRE(server.wait_for(10s) == std::future_status::ready);
    unblock.dismiss();
    CHECK(server.get() == Bytes{9});
}

TEST_CASE("TcpTlsTransport verifies the server by default",
          "[transport][tls][verify]") {
    EphemeralCert ec;  // self-signed, so no default trust store has it
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    // No CA given: the client used to skip verification altogether.
    const std::string error = client_handshake_error(acceptor, "127.0.0.1", TlsConfig{});
    INFO(error);
    CHECK(error.find("certificate") != std::string::npos);
}

TEST_CASE("insecure_skip_verify is an explicit opt-out", "[transport][tls][verify]") {
    EphemeralCert ec;
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    TlsConfig cfg;
    cfg.insecure_skip_verify = true;
    CHECK(client_handshake_error(acceptor, "127.0.0.1", cfg).empty());

    // A CA as well makes no sense: refused before any connection is made.
    // Nothing listens on the port, so a connect attempt would fail too,
    // only later and with a different error.
    uint16_t closed_port = 0;
    {
        RawListener probe;
        closed_port = probe.port();
    }
    cfg.ca_pem_path = ec.cert;
    Session sess(2, FeatureSet{});
    try {
        TcpTlsTransport client(sess, "127.0.0.1", closed_port, cfg);
        FAIL("insecure_skip_verify together with ca_pem_path was accepted");
    } catch (const TlsConnectionError& e) {
        FAIL("expected a configuration error, got: " << e.what());
    } catch (const std::runtime_error& e) {
        CHECK(std::string(e.what()).find("insecure_skip_verify") != std::string::npos);
    }
}

TEST_CASE("a trusted certificate issued for another name is rejected",
          "[transport][tls][verify]") {
    EphemeralCert ec;
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    TlsConfig cfg = client_config(ec);
    cfg.sni_hostname = "evil.example";
    const std::string error = client_handshake_error(acceptor, "127.0.0.1", cfg);
    INFO(error);
    CHECK(error.find("hostname mismatch") != std::string::npos);
}

TEST_CASE("without sni_hostname the client verifies the host it dialled",
          "[transport][tls][verify]") {
    // Trusted CA, but the certificate names only "localhost".
    EphemeralCert ec("DNS:localhost");
    TlsAcceptor acceptor("127.0.0.1", 0, server_config(ec));
    TlsConfig cfg = client_config(ec);  // no sni_hostname
    cfg.connect_timeout = 1s;           // "localhost" may try ::1 first (Windows)

    const std::string error = client_handshake_error(acceptor, "127.0.0.1", cfg);
    INFO(error);
    // A CA without --sni used to accept any certificate it had signed.
    CHECK(error.find("IP address mismatch") != std::string::npos);
    // The name on the certificate passes.
    CHECK(client_handshake_error(acceptor, "localhost", cfg).empty());
}

#ifdef _WIN32
// The Windows trust store (Review TLS-8). OpenSSL's default paths are not
// it, so a client given no CA bundle could verify no public server.
namespace {

namespace tls_detail = nocturne::transport::tls::detail;
using tls_detail::CertContextPtr;
using tls_detail::CertStorePtr;
using tls_detail::X509Ptr;

constexpr DWORD kCertEncoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

// Sets an environment variable for one test and restores it afterwards.
class ScopedEnv {
public:
    ScopedEnv(std::string name, const std::string& value) : name_(std::move(name)) {
        if (const char* old = std::getenv(name_.c_str())) old_ = old;
        REQUIRE(::_putenv_s(name_.c_str(), value.c_str()) == 0);
    }
    ~ScopedEnv() { ::_putenv_s(name_.c_str(), old_ ? old_->c_str() : ""); }  // "" unsets
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

private:
    std::string name_;
    std::optional<std::string> old_;
};

struct X509StackFreer {
    void operator()(STACK_OF(X509)* sk) const noexcept { sk_X509_pop_free(sk, X509_free); }
};
using X509Stack = std::unique_ptr<STACK_OF(X509), X509StackFreer>;

// The certificates in @p store, a reference to each.
X509Stack certs_in(X509_STORE* store) {
    X509Stack certs(X509_STORE_get1_all_certs(store));
    REQUIRE(certs != nullptr);
    return certs;
}

std::string common_name(const X509* cert) {
    std::array<char, 256> cn{};
    const int n = X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName,
                                            cn.data(), static_cast<int>(cn.size()));
    return n > 0 ? std::string(cn.data(), static_cast<std::size_t>(n)) : std::string();
}

std::set<std::string> common_names(X509_STORE* store) {
    const X509Stack certs = certs_in(store);
    std::set<std::string> names;
    for (int i = 0; i < sk_X509_num(certs.get()); ++i) {
        names.insert(common_name(sk_X509_value(certs.get(), i)));
    }
    return names;
}

std::vector<unsigned char> der_of(const X509* cert) {
    const int len = i2d_X509(cert, nullptr);
    REQUIRE(len > 0);
    std::vector<unsigned char> der(static_cast<std::size_t>(len));
    unsigned char* out = der.data();
    REQUIRE(i2d_X509(cert, &out) == len);
    return der;
}

// A self-signed Ed25519 certificate for @p cn.
X509Ptr self_signed(const std::string& cn) {
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), &EVP_PKEY_free);
    REQUIRE(key != nullptr);
    X509Ptr cert(X509_new());
    REQUIRE(cert != nullptr);
    REQUIRE(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) == 1);
    REQUIRE(X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0) != nullptr);
    REQUIRE(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 60 * 60 * 24) != nullptr);
    REQUIRE(X509_set_pubkey(cert.get(), key.get()) == 1);
    const std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(),
                                                                     &X509_NAME_free);
    REQUIRE(name != nullptr);
    REQUIRE(X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
                                       reinterpret_cast<const unsigned char*>(cn.c_str()),
                                       -1, -1, 0) == 1);
    REQUIRE(X509_set_subject_name(cert.get(), name.get()) == 1);
    REQUIRE(X509_set_issuer_name(cert.get(), name.get()) == 1);
    REQUIRE(X509_sign(cert.get(), key.get(), nullptr) > 0);
    return cert;
}

// Adds a fresh self-signed certificate for @p cn to @p store and returns
// the store entry, on which a test sets the properties Windows keeps.
CertContextPtr add_self_signed(HCERTSTORE store, const std::string& cn) {
    const std::vector<unsigned char> der = der_of(self_signed(cn).get());
    PCCERT_CONTEXT entry = nullptr;
    REQUIRE(::CertAddEncodedCertificateToStore(store, kCertEncoding, der.data(),
                                               static_cast<DWORD>(der.size()),
                                               CERT_STORE_ADD_ALWAYS, &entry));
    return CertContextPtr(entry);
}

// The purposes an entry is good for, as Microsoft's root program or an
// administrator restricts them; an empty list means none.
void set_usage(PCCERT_CONTEXT entry, std::vector<const char*> oids) {
    CERT_ENHKEY_USAGE usage{static_cast<DWORD>(oids.size()), const_cast<LPSTR*>(oids.data())};
    REQUIRE(::CertSetEnhancedKeyUsage(entry, &usage));
}

void set_blob_property(PCCERT_CONTEXT entry, DWORD id, std::vector<BYTE> value) {
    CRYPT_DATA_BLOB blob{static_cast<DWORD>(value.size()), value.data()};
    REQUIRE(::CertSetCertificateContextProperty(entry, id, 0, &blob));
}

// The purposes Windows has distrusted an entry for.
void set_disallowed_usage(PCCERT_CONTEXT entry, std::vector<const char*> oids) {
    CERT_ENHKEY_USAGE usage{static_cast<DWORD>(oids.size()), const_cast<LPSTR*>(oids.data())};
    DWORD len = 0;
    REQUIRE(::CryptEncodeObject(X509_ASN_ENCODING, szOID_ENHANCED_KEY_USAGE, &usage, nullptr,
                                &len));
    std::vector<BYTE> encoded(len);
    REQUIRE(::CryptEncodeObject(X509_ASN_ENCODING, szOID_ENHANCED_KEY_USAGE, &usage,
                                encoded.data(), &len));
    encoded.resize(len);
    set_blob_property(entry, tls_detail::kDisallowedEkuProp, std::move(encoded));
}

// The verdict on @p entry's certificate, on its own, against @p trust.
int verify_alone(X509_STORE* trust, PCCERT_CONTEXT entry) {
    const unsigned char* der = entry->pbCertEncoded;
    const X509Ptr cert(d2i_X509(nullptr, &der, static_cast<long>(entry->cbCertEncoded)));
    REQUIRE(cert != nullptr);
    const std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> ctx(
        X509_STORE_CTX_new(), &X509_STORE_CTX_free);
    REQUIRE(ctx != nullptr);
    REQUIRE(X509_STORE_CTX_init(ctx.get(), trust, cert.get(), nullptr) == 1);
    (void)X509_verify_cert(ctx.get());
    return X509_STORE_CTX_get_error(ctx.get());
}

} // namespace

TEST_CASE("a client given no CA bundle trusts the Windows ROOT store",
          "[transport][tls][verify][windows]") {
    // OpenSSL's own defaults point nowhere here, so whatever the client
    // trusts came from Windows. Before the fix it trusted nothing.
    const std::string nowhere =
        (std::filesystem::temp_directory_path() / "nocturne-no-such-ca").string();
    const ScopedEnv no_file("SSL_CERT_FILE", nowhere);
    const ScopedEnv no_dir("SSL_CERT_DIR", nowhere);

    const tls_detail::CtxPtr ctx = tls_detail::make_client_ctx(TlsConfig{});
    const X509Stack trusted = certs_in(SSL_CTX_get_cert_store(ctx.get()));
    INFO("certificates trusted: " << sk_X509_num(trusted.get()));
    REQUIRE(sk_X509_num(trusted.get()) > 0);

    // Each one is in the ROOT store (the current user's, which includes the
    // machine's).
    const CertStorePtr roots(::CertOpenStore(
        CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, L"ROOT"));
    REQUIRE(roots != nullptr);
    for (int i = 0; i < sk_X509_num(trusted.get()); ++i) {
        const X509* cert = sk_X509_value(trusted.get(), i);
        const std::vector<unsigned char> der = der_of(cert);
        const CertContextPtr entry(::CertCreateCertificateContext(
            kCertEncoding, der.data(), static_cast<DWORD>(der.size())));
        REQUIRE(entry != nullptr);
        INFO(common_name(cert));
        CHECK(tls_detail::windows_store_holds(roots.get(), entry.get()));
    }

    // A CA bundle replaces the default store altogether.
    EphemeralCert ec;
    const tls_detail::CtxPtr with_ca = tls_detail::make_client_ctx(client_config(ec));
    CHECK(common_names(SSL_CTX_get_cert_store(with_ca.get())) ==
          std::set<std::string>{"localhost"});
}

TEST_CASE("only the roots Windows trusts for TLS servers join the trust store",
          "[transport][tls][verify][windows]") {
    const CertStorePtr roots(::CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    const CertStorePtr distrusted(::CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    REQUIRE(roots != nullptr);
    REQUIRE(distrusted != nullptr);

    // Each entry is named for what Windows says about it.
    const CertContextPtr plain = add_self_signed(roots.get(), "plain");  // every purpose
    const CertContextPtr tls_server = add_self_signed(roots.get(), "tls-server");
    set_usage(tls_server.get(), {szOID_PKIX_KP_SERVER_AUTH, szOID_PKIX_KP_CLIENT_AUTH});
    const CertContextPtr any_purpose = add_self_signed(roots.get(), "any-purpose");
    set_usage(any_purpose.get(), {szOID_ANY_ENHANCED_KEY_USAGE});
    // Distrusted for another purpose only, as Microsoft does with GlobalSign's
    // roots for OCSP signing.
    const CertContextPtr ocsp_distrusted = add_self_signed(roots.get(), "ocsp-distrusted");
    set_disallowed_usage(ocsp_distrusted.get(), {szOID_PKIX_KP_OCSP_SIGNING});

    // Code signing only, like several roots Microsoft ships for code
    // signing or time stamping; OpenSSL alone would trust it for TLS
    // servers, since the restriction lives in the store, not the certificate.
    const CertContextPtr code_signing = add_self_signed(roots.get(), "code-signing");
    set_usage(code_signing.get(), {szOID_PKIX_KP_CODE_SIGNING});
    const CertContextPtr no_purpose = add_self_signed(roots.get(), "no-purpose");
    set_usage(no_purpose.get(), {});
    const CertContextPtr untrusted = add_self_signed(roots.get(), "untrusted");
    REQUIRE(::CertAddCertificateContextToStore(distrusted.get(), untrusted.get(),
                                               CERT_STORE_ADD_ALWAYS, nullptr));
    // Distrusted for certificates issued after a date: OpenSSL cannot apply
    // that rule, so the root is left out altogether.
    const CertContextPtr dated = add_self_signed(roots.get(), "dated");
    FILETIME since{};
    ::GetSystemTimeAsFileTime(&since);
    std::vector<BYTE> since_bytes(sizeof(since));
    std::memcpy(since_bytes.data(), &since, sizeof(since));
    set_blob_property(dated.get(), tls_detail::kDisallowedFiletimeProp, std::move(since_bytes));
    const CertContextPtr tls_distrusted = add_self_signed(roots.get(), "tls-distrusted");
    set_disallowed_usage(tls_distrusted.get(),
                         {szOID_PKIX_KP_CLIENT_AUTH, szOID_PKIX_KP_SERVER_AUTH});

    const std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> trust(X509_STORE_new(),
                                                                        &X509_STORE_free);
    REQUIRE(trust != nullptr);
    CHECK(tls_detail::add_windows_roots(trust.get(), roots.get(), distrusted.get()) == 4);
    CHECK(common_names(trust.get()) ==
          std::set<std::string>{"any-purpose", "ocsp-distrusted", "plain", "tls-server"});

    // The ones taken are trust anchors; the others are not.
    CHECK(verify_alone(trust.get(), plain.get()) == X509_V_OK);
    CHECK(verify_alone(trust.get(), tls_server.get()) == X509_V_OK);
    CHECK(verify_alone(trust.get(), code_signing.get()) ==
          X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
    CHECK(verify_alone(trust.get(), untrusted.get()) == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
}
#endif  // _WIN32
