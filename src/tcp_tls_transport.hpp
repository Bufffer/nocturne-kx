#pragma once

// TCP/TLS transport adapter for Nocturne-KX (P2.5).
//
// Drop-in sibling of MemoryTransport (transport.hpp). Operates on the same
// `Session`/`Frame` types — Session handles sequencing, ACK/NAK, and retries;
// this class only carries serialized frames over a real socket+TLS pipe.
//
// Design points:
//   - TLS 1.3 only. Older versions explicitly disabled (SSL_OP_NO_TLSv1_2 etc).
//   - Optional mTLS:
//       * Server: TlsConfig::require_client_cert => SSL_VERIFY_PEER |
//         SSL_VERIFY_FAIL_IF_NO_PEER_CERT and CA bundle for client verification.
//       * Client: TlsConfig::ca_pem_path + TlsConfig::sni_hostname enables
//         SNI + hostname verification (SSL_set1_host).
//   - Framing on top of TLS stream: 4-byte big-endian length prefix, then the
//     output of transport::serialize_frame(). The Session's frame format
//     already self-describes its own length, but length-prefixing makes the
//     reader trivial and bounds the per-call allocation.
//   - Synchronous API: send() and receive_blocking() are blocking calls. The
//     caller decides threading. SSL_MODE_AUTO_RETRY is set so partial reads
//     during renegotiation don't surface as WANT_READ to callers.
//
// Out of scope (intentional): async I/O, ALPN, OCSP stapling, session
// resumption, connection pooling, QUIC. The Session retry mechanism above
// this class handles the application-level reliability we need.

#include "transport.hpp"

#include <array>
#include <climits>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #ifdef _MSC_VER
    #pragma comment(lib, "Ws2_32.lib")
  #endif
#else
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <sys/socket.h>
  #include <sys/types.h>
  #include <unistd.h>
#endif

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#ifndef _WIN32
#include <csignal>
#endif

namespace nocturne {
namespace transport {
namespace tls {

struct TlsConfig {
    // Server: cert chain + private key (required to listen).
    // Client: optional, only needed for mTLS.
    std::string cert_pem_path;
    std::string key_pem_path;

    // Trust anchor for verifying the peer (PEM bundle).
    // Server: enables client cert verification.
    // Client: validates the server's cert. If empty, client uses OpenSSL's
    // default trust store (only useful for public CAs).
    std::optional<std::string> ca_pem_path;

    // Server-only: refuse the connection if the client presents no cert.
    bool require_client_cert = false;

    // Client-only: hostname for SNI + RFC 6125 hostname verification.
    // If empty, hostname verification is skipped (test-only path).
    std::string sni_hostname;
};

namespace detail {

#ifdef _WIN32
using native_socket = SOCKET;
inline constexpr native_socket kInvalidSocket = INVALID_SOCKET;
#else
using native_socket = int;
inline constexpr native_socket kInvalidSocket = -1;
#endif

/**
 * @brief Owns one OS socket and closes it exactly once (move-only).
 *
 * Every socket this header opens is held by a Socket from the moment it
 * exists, so no exception path can leak it (NKX-AUD-013).
 */
class Socket {
public:
    Socket() noexcept = default;
    explicit Socket(native_socket s) noexcept : s_(s) {}
    Socket(Socket&& other) noexcept : s_(std::exchange(other.s_, kInvalidSocket)) {}
    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) reset(std::exchange(other.s_, kInvalidSocket));
        return *this;
    }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    ~Socket() { reset(); }

    [[nodiscard]] native_socket get() const noexcept { return s_; }
    [[nodiscard]] bool valid() const noexcept { return s_ != kInvalidSocket; }

    /// Closes the owned socket (if any) and takes ownership of @p s.
    void reset(native_socket s = kInvalidSocket) noexcept {
        if (s_ != kInvalidSocket) {
#ifdef _WIN32
            ::closesocket(s_);
#else
            ::close(s_);
#endif
        }
        s_ = s;
    }

private:
    native_socket s_ = kInvalidSocket;
};

/**
 * @brief The socket as the int descriptor OpenSSL's socket BIO stores.
 *
 * Windows SOCKETs are 64-bit handles whose significant bits fit in 32, so
 * the conversion never loses bits in practice; it is checked rather than
 * truncated silently (NKX-AUD-013).
 */
inline int openssl_fd(const Socket& s) {
#ifdef _WIN32
    if (s.get() > static_cast<native_socket>(INT_MAX)) {
        throw std::runtime_error("TLS: socket handle does not fit OpenSSL's int descriptor");
    }
#endif
    return static_cast<int>(s.get());
}

struct AddrInfoDeleter {
    void operator()(addrinfo* p) const noexcept { if (p) ::freeaddrinfo(p); }
};
using AddrInfoPtr = std::unique_ptr<addrinfo, AddrInfoDeleter>;

inline void ensure_winsock_initialized() {
#ifdef _WIN32
    static std::once_flag flag;
    static int rc = 0;
    std::call_once(flag, []() {
        WSADATA wsa{};
        rc = WSAStartup(MAKEWORD(2, 2), &wsa);
    });
    if (rc != 0) {
        throw std::runtime_error("WSAStartup failed: " + std::to_string(rc));
    }
#endif
}

inline void ensure_openssl_initialized() {
    static std::once_flag flag;
    std::call_once(flag, []() {
        // OpenSSL 1.1+ auto-initializes; this is a no-op on modern versions
        // but keeps things explicit and safe on older builds.
        OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS |
                         OPENSSL_INIT_LOAD_CRYPTO_STRINGS, nullptr);

#ifndef _WIN32
        // SSL_write / SSL_shutdown write to the underlying socket fd.
        // If the peer has already closed the connection, the kernel sends
        // SIGPIPE which by default terminates the process — bypassing any
        // C++ exception handler. Ignoring SIGPIPE makes SSL_write return
        // SSL_ERROR_SYSCALL (errno=EPIPE) instead, which we already handle
        // as a runtime_error. Windows does not have SIGPIPE.
        ::signal(SIGPIPE, SIG_IGN);
#endif
    });
}

inline std::string openssl_last_error(const std::string& context) {
    unsigned long e = ERR_peek_last_error();
    if (e == 0) return context + ": (no OpenSSL error in queue)";
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    ERR_clear_error();
    return context + ": " + buf;
}

inline Socket tcp_connect(const std::string& host, uint16_t port) {
    ensure_winsock_initialized();

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    std::string port_str = std::to_string(port);
    struct addrinfo* raw_result = nullptr;
    int rc = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &raw_result);
    const AddrInfoPtr result(raw_result);
    if (rc != 0 || result == nullptr) {
        throw std::runtime_error("TLS resolve " + host + ":" + port_str +
                                 " failed: " +
                                 std::string(gai_strerror(rc)));
    }

    for (const struct addrinfo* it = result.get(); it != nullptr; it = it->ai_next) {
        Socket sock(::socket(it->ai_family, it->ai_socktype, it->ai_protocol));
        if (!sock.valid()) continue;
        if (::connect(sock.get(), it->ai_addr,
#ifdef _WIN32
                      static_cast<int>(it->ai_addrlen)
#else
                      it->ai_addrlen
#endif
                      ) == 0) {
            return sock;
        }
    }
    throw std::runtime_error("TLS TCP connect to " + host + ":" + port_str +
                             " failed");
}

inline Socket tcp_listen(const std::string& bind_host, uint16_t port) {
    ensure_winsock_initialized();

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;

    std::string port_str = std::to_string(port);
    struct addrinfo* raw_result = nullptr;
    int rc = ::getaddrinfo(bind_host.empty() ? nullptr : bind_host.c_str(),
                           port_str.c_str(), &hints, &raw_result);
    const AddrInfoPtr result(raw_result);
    if (rc != 0 || result == nullptr) {
        throw std::runtime_error("TLS bind resolve failed: " +
                                 std::string(gai_strerror(rc)));
    }

    Socket sock(::socket(result->ai_family, result->ai_socktype,
                         result->ai_protocol));
    if (!sock.valid()) {
        throw std::runtime_error("TLS listen socket() failed");
    }

    int yes = 1;
    ::setsockopt(sock.get(), SOL_SOCKET, SO_REUSEADDR,
                 reinterpret_cast<const char*>(&yes), sizeof(yes));

    if (::bind(sock.get(), result->ai_addr,
#ifdef _WIN32
               static_cast<int>(result->ai_addrlen)
#else
               result->ai_addrlen
#endif
               ) != 0) {
        throw std::runtime_error("TLS bind() failed");
    }

    if (::listen(sock.get(), 8) != 0) {
        throw std::runtime_error("TLS listen() failed");
    }
    return sock;
}

/// Port the listening socket is bound to (resolves an ephemeral port 0).
inline uint16_t bound_port(const Socket& sock) {
    struct sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (::getsockname(sock.get(), reinterpret_cast<struct sockaddr*>(&ss),
                      &len) != 0) {
        throw std::runtime_error("TLS getsockname() failed");
    }
    if (ss.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_port);
    }
    throw std::runtime_error("TLS listen socket has an unexpected address family");
}

inline void apply_tls13_only(SSL_CTX* ctx) {
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 |
                                 SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 |
                                 SSL_OP_NO_TLSv1_2 |
                                 SSL_OP_NO_COMPRESSION |
                                 SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY);
}

struct CtxDeleter { void operator()(SSL_CTX* p) const { if (p) SSL_CTX_free(p); } };
struct SslDeleter { void operator()(SSL* p) const { if (p) SSL_free(p); } };
using CtxPtr = std::unique_ptr<SSL_CTX, CtxDeleter>;
using SslPtr = std::unique_ptr<SSL, SslDeleter>;

/// New SSL for @p sock. The socket BIO does not own the descriptor: @p sock
/// does, and must outlive the returned SSL.
inline SslPtr new_ssl(SSL_CTX* ctx, const Socket& sock) {
    SslPtr ssl(SSL_new(ctx));
    if (!ssl) throw std::runtime_error(openssl_last_error("SSL_new"));
    if (SSL_set_fd(ssl.get(), openssl_fd(sock)) != 1) {
        throw std::runtime_error(openssl_last_error("SSL_set_fd"));
    }
    return ssl;
}

inline CtxPtr make_server_ctx(const TlsConfig& cfg) {
    ensure_openssl_initialized();
    CtxPtr ctx(SSL_CTX_new(TLS_server_method()));
    if (!ctx) throw std::runtime_error(openssl_last_error("SSL_CTX_new server"));
    apply_tls13_only(ctx.get());
    // No TLS 1.3 session tickets: nothing here resumes sessions. A server
    // that sends tickets writes after the client's Finished; if the client
    // has already closed, its stack answers with RST and the server's
    // SSL_accept fails with SSL_ERROR_SYSCALL (short-lived connections were
    // lost, most often on Windows).
    SSL_CTX_set_num_tickets(ctx.get(), 0);

    if (cfg.cert_pem_path.empty() || cfg.key_pem_path.empty()) {
        throw std::runtime_error("TLS server requires cert + key PEM paths");
    }
    if (SSL_CTX_use_certificate_chain_file(ctx.get(),
                                           cfg.cert_pem_path.c_str()) != 1) {
        throw std::runtime_error(openssl_last_error("load server cert"));
    }
    if (SSL_CTX_use_PrivateKey_file(ctx.get(), cfg.key_pem_path.c_str(),
                                    SSL_FILETYPE_PEM) != 1) {
        throw std::runtime_error(openssl_last_error("load server key"));
    }
    if (SSL_CTX_check_private_key(ctx.get()) != 1) {
        throw std::runtime_error("TLS server cert/key mismatch");
    }

    if (cfg.require_client_cert) {
        if (!cfg.ca_pem_path) {
            throw std::runtime_error(
                "TLS server: require_client_cert needs ca_pem_path for verification");
        }
        if (SSL_CTX_load_verify_locations(ctx.get(),
                                          cfg.ca_pem_path->c_str(),
                                          nullptr) != 1) {
            throw std::runtime_error(openssl_last_error("load server CA bundle"));
        }
        SSL_CTX_set_verify(ctx.get(),
                           SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                           nullptr);
        SSL_CTX_set_verify_depth(ctx.get(), 4);
    } else {
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);
    }
    return ctx;
}

inline CtxPtr make_client_ctx(const TlsConfig& cfg) {
    ensure_openssl_initialized();
    CtxPtr ctx(SSL_CTX_new(TLS_client_method()));
    if (!ctx) throw std::runtime_error(openssl_last_error("SSL_CTX_new client"));
    apply_tls13_only(ctx.get());

    if (cfg.ca_pem_path) {
        if (SSL_CTX_load_verify_locations(ctx.get(),
                                          cfg.ca_pem_path->c_str(),
                                          nullptr) != 1) {
            throw std::runtime_error(openssl_last_error("load client CA bundle"));
        }
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_verify_depth(ctx.get(), 4);
    } else {
        // No CA configured: skip verification. Useful for tests against
        // self-signed certs; production callers MUST set ca_pem_path.
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);
    }

    // Optional client cert (mTLS).
    if (!cfg.cert_pem_path.empty()) {
        if (SSL_CTX_use_certificate_chain_file(ctx.get(),
                                               cfg.cert_pem_path.c_str()) != 1) {
            throw std::runtime_error(openssl_last_error("load client cert"));
        }
        if (cfg.key_pem_path.empty()) {
            throw std::runtime_error("TLS client cert provided without key");
        }
        if (SSL_CTX_use_PrivateKey_file(ctx.get(), cfg.key_pem_path.c_str(),
                                        SSL_FILETYPE_PEM) != 1) {
            throw std::runtime_error(openssl_last_error("load client key"));
        }
    }
    return ctx;
}

} // namespace detail

class TcpTlsTransport;

/**
 * @brief Listens on a TCP port and produces TcpTlsTransport instances per
 *        accepted connection. Owns the SSL_CTX shared across accepts.
 */
class TlsAcceptor {
public:
    TlsAcceptor(const std::string& bind_host, uint16_t port,
                const TlsConfig& cfg)
        : ctx_(detail::make_server_ctx(cfg)),
          listen_sock_(detail::tcp_listen(bind_host, port)),
          local_port_(detail::bound_port(listen_sock_)) {}

    TlsAcceptor(const TlsAcceptor&) = delete;
    TlsAcceptor& operator=(const TlsAcceptor&) = delete;

    uint16_t local_port() const { return local_port_; }

    /**
     * @brief Blocking accept + TLS handshake. Returns a transport bound to
     *        @p sess. Throws on accept or handshake failure.
     */
    TcpTlsTransport accept(Session& sess);

    void close() noexcept { listen_sock_.reset(); }

private:
    detail::CtxPtr ctx_;
    detail::Socket listen_sock_;
    uint16_t local_port_ = 0;
};

class TcpTlsTransport {
public:
    /**
     * @brief Client-side: connect to host:port, perform TLS 1.3 handshake.
     *
     * Every resource is a member that owns itself, so if the handshake (or
     * anything else in the body) throws, the socket is closed as well
     * (NKX-AUD-013: the raw descriptor used to leak).
     */
    TcpTlsTransport(Session& sess,
                    const std::string& host, uint16_t port,
                    const TlsConfig& cfg)
        : sess_(&sess),
          ctx_(detail::make_client_ctx(cfg)),
          sock_(detail::tcp_connect(host, port)),
          ssl_(detail::new_ssl(ctx_.get(), sock_)) {
        if (!cfg.sni_hostname.empty()) {
            // SNI
            SSL_set_tlsext_host_name(ssl_.get(), cfg.sni_hostname.c_str());
            // RFC 6125 hostname verification (only effective if CA configured).
            if (cfg.ca_pem_path) {
                SSL_set1_host(ssl_.get(), cfg.sni_hostname.c_str());
            }
        }

        if (SSL_connect(ssl_.get()) != 1) {
            throw std::runtime_error(detail::openssl_last_error("TLS connect"));
        }
    }

    ~TcpTlsTransport() { close(); }

    TcpTlsTransport(const TcpTlsTransport&) = delete;
    TcpTlsTransport& operator=(const TcpTlsTransport&) = delete;
    TcpTlsTransport(TcpTlsTransport&& other) noexcept = default;
    TcpTlsTransport& operator=(TcpTlsTransport&& other) noexcept {
        if (this != &other) {
            close();  // Shut our own connection down cleanly first.
            sess_ = other.sess_;
            ctx_ = std::move(other.ctx_);
            sock_ = std::move(other.sock_);
            ssl_ = std::move(other.ssl_);
        }
        return *this;
    }

    bool is_open() const noexcept { return ssl_ != nullptr; }

    /**
     * @brief Serialize @p f, prefix with 4-byte BE length, push over TLS.
     *        Tracks the frame in Session for retry accounting (consistent
     *        with MemoryTransport::send).
     */
    void send(const Frame& f) {
        if (!is_open()) throw std::runtime_error("TLS send on closed transport");
        auto raw = serialize_frame(f);
        if (raw.size() > 0xFFFFFFFFu) {
            throw std::runtime_error("TLS frame too large for u32 length");
        }

        std::array<uint8_t, 4> hdr{};
        uint32_t n = static_cast<uint32_t>(raw.size());
        hdr[0] = static_cast<uint8_t>((n >> 24) & 0xFF);
        hdr[1] = static_cast<uint8_t>((n >> 16) & 0xFF);
        hdr[2] = static_cast<uint8_t>((n >> 8) & 0xFF);
        hdr[3] = static_cast<uint8_t>(n & 0xFF);

        write_all(hdr.data(), hdr.size());
        write_all(raw.data(), raw.size());
        sess_->track_sent(f, std::move(raw));  // Last use: hand the buffer over.
    }

    /**
     * @brief Block until one full frame is received and parsed. Returns
     *        std::nullopt on clean peer close.
     */
    std::optional<Frame> receive_blocking() {
        if (!is_open()) return std::nullopt;

        std::array<uint8_t, 4> hdr{};
        if (!read_all(hdr.data(), hdr.size())) return std::nullopt;

        uint32_t len = (static_cast<uint32_t>(hdr[0]) << 24) |
                       (static_cast<uint32_t>(hdr[1]) << 16) |
                       (static_cast<uint32_t>(hdr[2]) << 8) |
                       static_cast<uint32_t>(hdr[3]);
        // Cap frame size to prevent a malicious peer from forcing a huge
        // allocation. 16 MiB is well above any expected Nocturne frame.
        if (len > (16u * 1024u * 1024u)) {
            throw std::runtime_error("TLS frame length exceeds 16 MiB cap");
        }

        Bytes raw(len);
        if (len > 0 && !read_all(raw.data(), raw.size())) {
            throw std::runtime_error("TLS truncated read mid-frame");
        }
        return parse_frame(raw);
    }

    void close() noexcept {
        if (ssl_) {
            // Best effort: ignore errors during shutdown.
            SSL_shutdown(ssl_.get());
            ERR_clear_error();
        }
        ssl_.reset();
        sock_.reset();
        ctx_.reset();
    }

private:
    // Server-side ctor used by TlsAcceptor::accept. The SSL keeps its own
    // reference to the acceptor's SSL_CTX, so ctx_ stays empty here.
    TcpTlsTransport(Session& sess, detail::Socket sock,
                    detail::SslPtr ssl) noexcept
        : sess_(&sess),
          sock_(std::move(sock)),
          ssl_(std::move(ssl)) {}

    friend class TlsAcceptor;

    void write_all(const uint8_t* buf, size_t len) {
        size_t off = 0;
        while (off < len) {
            int n = SSL_write(ssl_.get(), buf + off,
                              static_cast<int>(len - off));
            if (n <= 0) {
                throw std::runtime_error(
                    detail::openssl_last_error("TLS SSL_write"));
            }
            off += static_cast<size_t>(n);
        }
    }

    bool read_all(uint8_t* buf, size_t len) {
        size_t off = 0;
        while (off < len) {
            int n = SSL_read(ssl_.get(), buf + off,
                             static_cast<int>(len - off));
            if (n == 0) {
                // Clean close (close_notify). At off=0 this is a graceful EOF
                // between frames; mid-frame it means the peer truncated us.
                if (off == 0) return false;
                throw std::runtime_error("TLS truncated mid-frame");
            }
            if (n < 0) {
                throw std::runtime_error(
                    detail::openssl_last_error("TLS SSL_read"));
            }
            off += static_cast<size_t>(n);
        }
        return true;
    }

    // Declaration order is destruction order in reverse: the SSL goes first,
    // then the socket it reads from, then the client's context.
    Session* sess_ = nullptr;
    detail::CtxPtr ctx_;       // client owns its ctx; server side is null
    detail::Socket sock_;
    detail::SslPtr ssl_;       // non-null exactly while the transport is open
};

inline TcpTlsTransport TlsAcceptor::accept(Session& sess) {
    struct sockaddr_storage peer{};
    socklen_t plen = sizeof(peer);
    detail::Socket client(::accept(
        listen_sock_.get(), reinterpret_cast<struct sockaddr*>(&peer), &plen));
    if (!client.valid()) {
        throw std::runtime_error("TLS accept() failed");
    }

    detail::SslPtr ssl = detail::new_ssl(ctx_.get(), client);
    if (SSL_accept(ssl.get()) != 1) {
        throw std::runtime_error(detail::openssl_last_error("TLS handshake"));
    }
    return TcpTlsTransport(sess, std::move(client), std::move(ssl));
}

} // namespace tls
} // namespace transport
} // namespace nocturne
