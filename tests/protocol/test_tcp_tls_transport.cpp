// TCP/TLS transport adapter loopback tests (P2.5).
//
// In-process roundtrip: a server thread accepts on 127.0.0.1, client connects,
// frames travel through the actual TLS pipe, parse_frame round-trips them.
// Self-signed Ed25519 X.509 cert is generated on the fly with the OpenSSL EVP
// API and written to a tempdir for SSL_CTX_use_certificate_chain_file().
//
// Tests:
//   1. Plain TLS 1.3 — no client cert, client skips peer verification.
//   2. mTLS — server requires client cert; same self-signed pair acts as
//      both server cert and client cert (OK for a loopback test).
//   3. Bad cert path is rejected up front.
//
// POSIX-only at compile time (matches MemoryTransport's CI surface).

#include <catch2/catch_test_macros.hpp>

#include "tcp_tls_transport.hpp"
#include "transport.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <future>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using nocturne::transport::Bytes;
using nocturne::transport::DataPayload;
using nocturne::transport::FeatureSet;
using nocturne::transport::Frame;
using nocturne::transport::FrameType;
using nocturne::transport::Session;
using nocturne::transport::tls::TcpTlsTransport;
using nocturne::transport::tls::TlsAcceptor;
using nocturne::transport::tls::TlsConfig;

namespace {

// Generate an Ed25519 self-signed cert (CN=localhost) and write cert + key
// to the given file paths in PEM. Throws on any OpenSSL failure — we do not
// expect this to fail on Ubuntu CI.
void generate_self_signed_pem(const std::string& cert_path,
                              const std::string& key_path) {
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

    EphemeralCert() {
        auto ns = std::chrono::steady_clock::now().time_since_epoch().count();
        dir = std::filesystem::temp_directory_path() /
              ("nocturne-tls-test-" +
               std::to_string(reinterpret_cast<uintptr_t>(this)) + "-" +
               std::to_string(static_cast<uint64_t>(ns)));
        std::filesystem::create_directories(dir);
        cert = (dir / "cert.pem").string();
        key  = (dir / "key.pem").string();
        generate_self_signed_pem(cert, key);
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

// A plain TCP listener on 127.0.0.1 with an ephemeral port.
class RawListener {
public:
    explicit RawListener(int backlog = 8) {
        nocturne::transport::tls::detail::ensure_winsock_initialized();
        sock_ = RawSocket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        REQUIRE(sock_.valid());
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
    // No CA configured ⇒ client skips server verification (test only).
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
    // No ca_pem_path on client side: skip server verification (test only).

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
        TlsConfig client_cfg;
        TcpTlsTransport client(client_sess, "127.0.0.1", port, client_cfg);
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
