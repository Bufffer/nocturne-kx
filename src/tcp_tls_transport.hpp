#pragma once

// TCP/TLS transport adapter for Nocturne-KX (P2.5).
//
// Drop-in sibling of MemoryTransport (transport.hpp). Operates on the same
// `Session`/`Frame` types — Session handles sequencing, ACK/NAK, and retries;
// this class only carries serialized frames over a real socket+TLS pipe.
//
// Design points:
//   - TLS 1.3 only. Older versions explicitly disabled (SSL_OP_NO_TLSv1_2 etc).
//   - The client always verifies the server: the chain against
//     TlsConfig::ca_pem_path (default: OpenSSL's trust store and, on
//     Windows, the system ROOT store) and the name against
//     TlsConfig::sni_hostname, or else the host it dialled.
//     TlsConfig::insecure_skip_verify is the explicit opt-out (NKX-AUD-012).
//   - Optional mTLS:
//       * Server: TlsConfig::require_client_cert => SSL_VERIFY_PEER |
//         SSL_VERIFY_FAIL_IF_NO_PEER_CERT and CA bundle for client verification.
//       * Client: TlsConfig::cert_pem_path + key_pem_path present a client
//         certificate.
//   - Framing on top of TLS stream: 4-byte big-endian length prefix, then the
//     output of transport::serialize_frame(). The Session's frame format
//     already self-describes its own length, but length-prefixing makes the
//     reader trivial and bounds the per-call allocation. Prefix and frame
//     share one buffer and leave in one SSL_write, and TCP_NODELAY is set,
//     so a frame is not split into a tiny record that Nagle holds back.
//   - Synchronous API: send() and receive_blocking() block the calling
//     thread; the caller decides threading. Every wait runs against a fixed
//     deadline from TlsConfig (connect, handshake, frame start, whole
//     frame, whole connection) that bytes trickling in do not move: sockets
//     are non-blocking and each wait goes through poll() (select() on
//     Windows), so a silent or slow peer cannot hold a thread past those
//     limits, and a timeout means the same thing on every platform
//     (NKX-AUD-011, Review TLS-1).
//   - Failures confined to one connection throw TlsConnectionError (or its
//     TlsTimeoutError subclass); a brief shortage of descriptors in
//     accept() throws its TlsAcceptorBusy subclass. A TlsAcceptor that
//     throws one is unharmed: servers log the error and accept again.
//
// Out of scope (intentional): async I/O, ALPN, OCSP stapling, session
// resumption, connection pooling, QUIC. The Session retry mechanism above
// this class handles the application-level reliability we need.

#include "transport.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <wincrypt.h>  // the Windows ROOT store (Review TLS-8)
  #ifdef _MSC_VER
    #pragma comment(lib, "Ws2_32.lib")
    #pragma comment(lib, "Crypt32.lib")
  #endif
#else
  #include <arpa/inet.h>
  #include <cerrno>
  #include <fcntl.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <poll.h>
  #include <sys/socket.h>
  #include <sys/types.h>
  #include <unistd.h>
#endif

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#ifdef _WIN32
// <wincrypt.h> defines X509_NAME, OCSP_REQUEST and a few other OpenSSL type
// names as macros. <openssl/types.h> undefines them every time it is read
// (that part sits outside its include guard), so reading it again here
// covers a translation unit that included OpenSSL before this header, when
// the includes above change nothing.
#include <openssl/types.h>
#endif

// CMake turns the transport off for an OpenSSL older than 3.0; this stops a
// build that includes the header some other way (Review TLS-7).
// OPENSSL_VERSION_MAJOR itself first appeared in 3.0.
#if !defined(OPENSSL_VERSION_MAJOR) || OPENSSL_VERSION_MAJOR < 3
#error "tcp_tls_transport.hpp needs OpenSSL 3.0 or later (SSL_get0_peer_certificate)"
#endif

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
    // Client: validates the server's cert. If empty, the client uses
    // OpenSSL's default trust store and, on Windows, the roots Windows
    // trusts for TLS servers (only useful for public CAs). If set, only the
    // bundle's certificates are trusted.
    std::optional<std::string> ca_pem_path;

    // Server-only: refuse the connection if the client presents no cert.
    bool require_client_cert = false;

    // Client-only: name for SNI + RFC 6125 hostname verification. If empty,
    // the host passed to the constructor is used. An IP literal is matched
    // against the certificate's IP addresses and is not sent as SNI.
    std::string sni_hostname;

    // Client-only: accept any server certificate. For tests and deliberate
    // opt-outs only (CLI: --insecure-skip-verify); never with ca_pem_path.
    bool insecure_skip_verify = false;

    // Time limits; zero (or negative) disables one. Each is a fixed
    // deadline: bytes that trickle in do not move it. An idle limit that
    // every byte restarted let a peer hold a connection, and tls-recv,
    // forever with one byte every 29 s (Review TLS-1).
    //   connect_timeout:    TCP connect, for each resolved address tried.
    //   handshake_timeout:  the whole TLS handshake, on either side.
    //   io_timeout:         how long receive_blocking() waits for the next
    //                       frame to start, counted from the call.
    //   frame_timeout:      how long one whole frame may take: send()
    //                       counts from the call, receive_blocking() from
    //                       the frame's first byte.
    //   connection_timeout: how long the whole connection may last, counted
    //                       from accept() on the server and from the TCP
    //                       connect on the client, handshake included. It
    //                       cuts every limit above short, and once it has
    //                       passed the transport is closed. Off by default,
    //                       for long-lived connections; a server that
    //                       expects short ones sets it (tls-recv does).
    std::chrono::milliseconds connect_timeout{std::chrono::seconds(10)};
    std::chrono::milliseconds handshake_timeout{std::chrono::seconds(10)};
    std::chrono::milliseconds io_timeout{std::chrono::seconds(30)};
    std::chrono::milliseconds frame_timeout{std::chrono::seconds(30)};
    std::chrono::milliseconds connection_timeout{0};
};

/**
 * @brief A failure confined to one connection: refused or timed-out
 *        connect, failed or timed-out handshake, reset, truncated frame,
 *        I/O timeout; or TlsAcceptorBusy. A TlsAcceptor that throws it
 *        stays usable.
 */
class TlsConnectionError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/// A connect, handshake or I/O time limit from TlsConfig expired.
class TlsTimeoutError : public TlsConnectionError {
public:
    using TlsConnectionError::TlsConnectionError;
};

/**
 * @brief accept() found the process or host out of descriptors or buffers
 *        (EMFILE, ENFILE, ENOBUFS, ENOMEM; WSAEMFILE, WSAENOBUFS). The
 *        listening socket is fine and the client stays queued; the
 *        acceptor has already paused for TlsAcceptor::kBusyBackoff. Like
 *        any TlsConnectionError: report it and call accept() again.
 */
class TlsAcceptorBusy : public TlsConnectionError {
public:
    using TlsConnectionError::TlsConnectionError;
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

using Clock = std::chrono::steady_clock;
using Deadline = std::optional<Clock::time_point>;  // empty: no limit

inline Deadline deadline_after(std::chrono::milliseconds limit) {
    if (limit <= std::chrono::milliseconds::zero()) return std::nullopt;
    const auto now = Clock::now();
    // A limit too large to add (milliseconds::max(), say) means no limit.
    // (max)() is parenthesised: MSVC's <windows.h> defines a max(a, b)
    // macro unless NOMINMAX is set, and this header must build either way.
    if (limit >= std::chrono::duration_cast<std::chrono::milliseconds>(
                     (Clock::time_point::max)() - now)) {
        return std::nullopt;
    }
    return now + limit;
}

/// The earlier of two deadlines; an empty one (no limit) never wins.
inline Deadline earliest(const Deadline& a, const Deadline& b) noexcept {
    if (!a) return b;
    if (!b) return a;
    return *b < *a ? b : a;
}

inline bool has_passed(const Deadline& d) noexcept {
    return d && Clock::now() >= *d;
}

/// The limits a connection keeps from its TlsConfig once it is set up.
struct DataLimits {
    std::chrono::milliseconds io{};          // TlsConfig::io_timeout
    std::chrono::milliseconds frame{};       // TlsConfig::frame_timeout
    std::chrono::milliseconds connection{};  // TlsConfig::connection_timeout

    static DataLimits of(const TlsConfig& cfg) noexcept {
        return {cfg.io_timeout, cfg.frame_timeout, cfg.connection_timeout};
    }
};

inline int last_socket_error() noexcept {
#ifdef _WIN32
    return ::WSAGetLastError();
#else
    return errno;
#endif
}

inline std::string socket_error_text(int err) {
    std::string msg = std::system_category().message(err);
    // Windows messages end in, and can contain, line breaks.
    std::replace_if(msg.begin(), msg.end(),
                    [](char c) { return c == '\r' || c == '\n'; }, ' ');
    while (!msg.empty() && msg.back() == ' ') msg.pop_back();
    return msg + " (" + std::to_string(err) + ")";
}

/// Frames are small request/response units: send each one at once instead
/// of letting Nagle hold it back until the previous segment is ACKed. Best
/// effort: without it the connection is slower, not wrong.
inline void set_nodelay(const Socket& s) noexcept {
    int one = 1;
    (void)::setsockopt(s.get(), IPPROTO_TCP, TCP_NODELAY,
                       reinterpret_cast<const char*>(&one), sizeof(one));
}

inline void set_nonblocking(const Socket& s) {
#ifdef _WIN32
    u_long on = 1;
    const bool ok = ::ioctlsocket(s.get(), FIONBIO, &on) == 0;
#else
    const int flags = ::fcntl(s.get(), F_GETFL, 0);
    const bool ok = flags != -1 &&
                    ::fcntl(s.get(), F_SETFL, flags | O_NONBLOCK) != -1;
#endif
    if (!ok) {
        throw TlsConnectionError("TLS: cannot make the socket non-blocking: " +
                                 socket_error_text(last_socket_error()));
    }
}

enum class Wait : std::uint8_t { readable, writable, connected };

/**
 * @brief Waits until @p s is ready for @p what. Returns false once
 *        @p deadline has passed; an empty deadline waits indefinitely.
 */
inline bool wait_ready(const Socket& s, Wait what, const Deadline& deadline) {
    for (;;) {
        long long left_ms = -1;
        if (deadline) {
            const auto now = Clock::now();
            if (now >= *deadline) return false;
            // Round up: waking just short of the deadline must not spin.
            left_ms = std::chrono::ceil<std::chrono::milliseconds>(*deadline - now).count();
        }
#ifdef _WIN32
        // select(), not WSAPoll(): WSAPoll did not report a failed connect
        // before Windows 10 2004. A failed non-blocking connect shows up as
        // "exceptional"; that set is watched only while connecting, so
        // out-of-band data cannot turn a read wait into a busy loop.
        fd_set rd, wr, ex;
        FD_ZERO(&rd);
        FD_ZERO(&wr);
        FD_ZERO(&ex);
        if (what == Wait::readable) FD_SET(s.get(), &rd);
        else FD_SET(s.get(), &wr);
        if (what == Wait::connected) FD_SET(s.get(), &ex);
        timeval tv{};
        if (deadline) {
            const long long ms = std::min<long long>(left_ms, INT_MAX);
            tv.tv_sec = static_cast<long>(ms / 1000);
            tv.tv_usec = static_cast<long>((ms % 1000) * 1000);
        }
        const int rc = ::select(0, &rd, &wr, &ex, deadline ? &tv : nullptr);
        if (rc > 0) return true;
        if (rc == SOCKET_ERROR) {
            throw TlsConnectionError("TLS: select() failed: " +
                                     socket_error_text(last_socket_error()));
        }
#else
        pollfd p{};
        p.fd = s.get();
        p.events = what == Wait::readable ? POLLIN : POLLOUT;
        const int timeout =
            deadline ? static_cast<int>(std::min<long long>(left_ms, INT_MAX)) : -1;
        const int rc = ::poll(&p, 1, timeout);
        if (rc > 0) return true;  // ready, or an error the next call reports
        if (rc < 0 && errno != EINTR) {
            throw TlsConnectionError("TLS: poll() failed: " + socket_error_text(errno));
        }
#endif
        // Timed out or interrupted: loop and re-check the deadline.
    }
}

/// "192.0.2.7:443" or "[2001:db8::7]:443", numeric (no DNS lookup).
inline std::string endpoint_text(const sockaddr* sa, socklen_t len) {
    char host[1025] = {};  // NI_MAXHOST
    char serv[32] = {};    // NI_MAXSERV
    if (::getnameinfo(sa, len, host, sizeof(host), serv, sizeof(serv),
                      NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        return "?";
    }
    return sa->sa_family == AF_INET6
               ? "[" + std::string(host) + "]:" + serv
               : std::string(host) + ":" + serv;
}

/**
 * @brief Non-blocking connect to one resolved address, bounded by
 *        @p timeout. Returns an invalid Socket and sets @p why (and
 *        @p timed_out) when it fails; the socket stays non-blocking.
 */
inline Socket connect_one(const addrinfo& ai, std::chrono::milliseconds timeout,
                          std::string& why, bool& timed_out) {
    timed_out = false;
    Socket sock(::socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol));
    if (!sock.valid()) {
        why = "socket(): " + socket_error_text(last_socket_error());
        return {};
    }
    set_nonblocking(sock);
    if (::connect(sock.get(), ai.ai_addr, static_cast<socklen_t>(ai.ai_addrlen)) == 0) {
        return sock;
    }
    const int err = last_socket_error();
#ifdef _WIN32
    const bool pending = err == WSAEWOULDBLOCK;
#else
    const bool pending = err == EINPROGRESS || err == EINTR;
#endif
    if (!pending) {
        why = socket_error_text(err);
        return {};
    }
    if (!wait_ready(sock, Wait::connected, deadline_after(timeout))) {
        why = "timed out after " + std::to_string(timeout.count()) + " ms";
        timed_out = true;
        return {};
    }
    int so_error = 0;
    socklen_t len = sizeof(so_error);
    if (::getsockopt(sock.get(), SOL_SOCKET, SO_ERROR,
                     reinterpret_cast<char*>(&so_error), &len) != 0) {
        so_error = last_socket_error();
    }
    if (so_error != 0) {
        why = socket_error_text(so_error);
        return {};
    }
    return sock;
}

/**
 * @brief Connects to @p host, trying every address it resolves to in turn;
 *        each attempt gets @p timeout. Returns a non-blocking socket.
 */
inline Socket tcp_connect(const std::string& host, uint16_t port,
                          std::chrono::milliseconds timeout) {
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
        throw TlsConnectionError("TLS resolve " + host + ":" + port_str +
                                 " failed: " + std::string(gai_strerror(rc)));
    }

    std::string failures;
    bool all_timed_out = true;
    for (const struct addrinfo* it = result.get(); it != nullptr; it = it->ai_next) {
        std::string why;
        bool timed_out = false;
        Socket sock = connect_one(*it, timeout, why, timed_out);
        if (sock.valid()) {
            set_nodelay(sock);
            return sock;
        }
        all_timed_out = all_timed_out && timed_out;
        if (!failures.empty()) failures += "; ";
        failures += endpoint_text(it->ai_addr, static_cast<socklen_t>(it->ai_addrlen)) +
                    ": " + why;
    }
    const std::string msg =
        "TLS TCP connect to " + host + ":" + port_str + " failed: " + failures;
    if (all_timed_out) throw TlsTimeoutError(msg);
    throw TlsConnectionError(msg);
}

/// accept() errors that concern only the connection being accepted; the
/// listening socket is fine, so accepting again at once is right. On
/// Linux, accept() also passes on network errors already pending on the
/// new connection; accept(2) ("Error handling") lists them to retry.
inline bool accept_error_is_transient(int err) noexcept {
#ifdef _WIN32
    return err == WSAECONNRESET || err == WSAEINTR;
#else
    switch (err) {
    case EINTR:
    case ECONNABORTED:
    case EPROTO:
    case ENETDOWN:
    case ENOPROTOOPT:
    case EHOSTUNREACH:
    case EOPNOTSUPP:
    case ENETUNREACH:
#ifdef EHOSTDOWN
    case EHOSTDOWN:
#endif
#ifdef ENONET
    case ENONET:
#endif
        return true;
    default:
        return false;
    }
#endif
}

/// accept() errors that mean the process or host is out of descriptors or
/// buffers. The listening socket is fine and the condition passes once
/// connections close, but the client stays queued, so accepting again at
/// once would spin on it (Review TLS-9).
inline bool accept_error_is_exhaustion(int err) noexcept {
#ifdef _WIN32
    return err == WSAEMFILE || err == WSAENOBUFS;
#else
    return err == EMFILE || err == ENFILE || err == ENOBUFS || err == ENOMEM;
#endif
}

/// socket() / bind() errors that mean this host cannot use IPv6 at all, as
/// opposed to a port that is taken or forbidden.
inline bool ipv6_unavailable(int err) noexcept {
#ifdef _WIN32
    return err == WSAEAFNOSUPPORT || err == WSAEPROTONOSUPPORT || err == WSAEADDRNOTAVAIL;
#else
    return err == EAFNOSUPPORT || err == EPROTONOSUPPORT || err == EADDRNOTAVAIL;
#endif
}

/**
 * @brief Listens on @p bind_host:@p port, trying each address it resolves
 *        to until one can be bound.
 *
 * An empty @p bind_host means every interface: IPv6 "::" with IPV6_V6ONLY
 * off, which takes IPv4 clients too, and "0.0.0.0" only on a host without
 * IPv6 or without dual-stack sockets. Any other failure on "::" (a port
 * another socket holds, say) is reported instead: listening on IPv4 alone
 * would leave IPv6 clients to whoever holds "::" (Review TLS-12). The
 * first getaddrinfo() result used to win, which is "::" with V6ONLY on by
 * default on Windows (IPv4 clients were refused) and "0.0.0.0" with glibc
 * (IPv6 clients were refused) (NKX-AUD-013).
 */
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

    std::vector<const struct addrinfo*> candidates;
    for (const struct addrinfo* it = result.get(); it != nullptr; it = it->ai_next) {
        if (it->ai_family == AF_INET || it->ai_family == AF_INET6) candidates.push_back(it);
    }
    if (bind_host.empty()) {
        std::stable_partition(candidates.begin(), candidates.end(),
                              [](const struct addrinfo* ai) { return ai->ai_family == AF_INET6; });
    }

    std::string failures;
    const auto note = [&failures](const struct addrinfo* ai, const std::string& why) {
        if (!failures.empty()) failures += "; ";
        failures += endpoint_text(ai->ai_addr, static_cast<socklen_t>(ai->ai_addrlen)) +
                    ": " + why;
    };
    // Notes why @p ai failed at @p step; true if the next candidate may be
    // tried. For the wildcard, "::" may give way to IPv4 only for want of
    // IPv6.
    const auto failed = [&](const struct addrinfo* ai, const char* step, int err) {
        note(ai, std::string(step) + ": " + socket_error_text(err));
        return !bind_host.empty() || ai->ai_family != AF_INET6 || ipv6_unavailable(err);
    };
    for (const struct addrinfo* ai : candidates) {
        Socket sock(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
        if (!sock.valid()) {
            if (failed(ai, "socket()", last_socket_error())) continue;
            break;
        }

#ifdef _WIN32
        // No other socket, of any user, may bind this port while it is
        // ours. SO_REUSEADDR, set here before, means something else on
        // Windows than on POSIX: it let any later socket that set it too,
        // another user's included, share the port and take some of its
        // connections (Review TLS-3). Windows rebinds a port whose old
        // connections are in TIME_WAIT without help.
        int exclusive = 1;
        if (::setsockopt(sock.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                         reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0) {
            if (failed(ai, "SO_EXCLUSIVEADDRUSE", last_socket_error())) continue;
            break;
        }
#else
        // Rebind a port whose old connections are still in TIME_WAIT.
        int yes = 1;
        ::setsockopt(sock.get(), SOL_SOCKET, SO_REUSEADDR,
                     reinterpret_cast<const char*>(&yes), sizeof(yes));
#endif
        if (ai->ai_family == AF_INET6) {
            int v6only = 0;
            if (::setsockopt(sock.get(), IPPROTO_IPV6, IPV6_V6ONLY,
                             reinterpret_cast<const char*>(&v6only), sizeof(v6only)) != 0 &&
                bind_host.empty()) {
                // No dual-stack here: listen on IPv4 rather than IPv6 only.
                note(ai, "IPV6_V6ONLY=0: " + socket_error_text(last_socket_error()));
                continue;
            }
        }

        if (::bind(sock.get(), ai->ai_addr, static_cast<socklen_t>(ai->ai_addrlen)) != 0) {
            if (failed(ai, "bind()", last_socket_error())) continue;
            break;
        }
        if (::listen(sock.get(), 8) != 0) {
            if (failed(ai, "listen()", last_socket_error())) continue;
            break;
        }
        return sock;
    }
    throw std::runtime_error("TLS listen on " + (bind_host.empty() ? "*" : bind_host) +
                             ":" + port_str + " failed: " +
                             (failures.empty() ? "no IPv4/IPv6 address" : failures));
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

/// The address the listening socket is bound to, e.g. "[::]:4433".
inline std::string bound_address(const Socket& sock) {
    struct sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (::getsockname(sock.get(), reinterpret_cast<struct sockaddr*>(&ss),
                      &len) != 0) {
        throw std::runtime_error("TLS getsockname() failed");
    }
    return endpoint_text(reinterpret_cast<const struct sockaddr*>(&ss), len);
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

/**
 * @brief Why an SSL I/O call failed. @p ssl_error is SSL_get_error()'s
 *        verdict and @p sys_error the socket error captured right after
 *        the call; this also drains the thread's OpenSSL error queue.
 */
inline std::string ssl_failure_text(const SSL* ssl, int ssl_error, int sys_error) {
    std::string text;
    if (const unsigned long e = ERR_peek_last_error(); e != 0) {
        char buf[256];
        ERR_error_string_n(e, buf, sizeof(buf));
        text = buf;
    }
    ERR_clear_error();
    switch (ssl_error) {
    case SSL_ERROR_ZERO_RETURN:
        return "the peer closed the connection";
    case SSL_ERROR_SYSCALL:
        if (!text.empty()) return text;
        return sys_error != 0 ? socket_error_text(sys_error)
                              : "the peer closed the connection";
    case SSL_ERROR_SSL:
        if (const long v = SSL_get_verify_result(ssl); v != X509_V_OK) {
            const std::string reason = X509_verify_cert_error_string(v);
            text = text.empty() ? reason : text + " (" + reason + ")";
        }
        return text.empty() ? "TLS protocol error" : text;
    default:
        return "SSL error " + std::to_string(ssl_error);
    }
}

/**
 * @brief Drives SSL_accept (@p server) or SSL_connect on the non-blocking
 *        socket @p sock until the handshake completes; the whole handshake
 *        must fit in @p limit and end before @p connection_deadline.
 *        Throws TlsTimeoutError / TlsConnectionError.
 */
inline void run_handshake(SSL* ssl, const Socket& sock, bool server,
                          std::chrono::milliseconds limit,
                          const Deadline& connection_deadline, const std::string& peer) {
    const Deadline own = deadline_after(limit);
    const Deadline deadline = earliest(own, connection_deadline);
    for (;;) {
        ERR_clear_error();  // SSL_get_error() reads the queue: start empty
        const int rc = server ? SSL_accept(ssl) : SSL_connect(ssl);
        if (rc == 1) return;
        const int sys_error = last_socket_error();
        const int err = SSL_get_error(ssl, rc);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            if (!wait_ready(sock, err == SSL_ERROR_WANT_READ ? Wait::readable
                                                             : Wait::writable,
                            deadline)) {
                ERR_clear_error();
                if (deadline != own) {
                    throw TlsTimeoutError("TLS handshake with " + peer +
                                          " ran past the connection time limit");
                }
                throw TlsTimeoutError("TLS handshake with " + peer + " timed out after " +
                                      std::to_string(limit.count()) + " ms");
            }
            continue;
        }
        throw TlsConnectionError("TLS handshake with " + peer + " failed: " +
                                 ssl_failure_text(ssl, err, sys_error));
    }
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

#ifdef _WIN32
// ---- The Windows trust store (Review TLS-8) --------------------------------
//
// SSL_CTX_set_default_verify_paths() reads OpenSSL's OPENSSLDIR (or
// SSL_CERT_FILE / SSL_CERT_DIR). On Windows that is not the system trust
// store: an MSYS2 build looks in C:/msys64/ucrt64/etc/ssl, which is often
// empty and on other machines absent, so a client given no CA bundle could
// verify no public server. It now also trusts the roots in the Windows ROOT
// store, as far as Windows itself trusts them for TLS servers. Microsoft's
// root program limits many of them to other purposes, such as code signing,
// through store properties that OpenSSL never sees.

struct CertStoreCloser {
    void operator()(HCERTSTORE s) const noexcept { ::CertCloseStore(s, 0); }
};
using CertStorePtr = std::unique_ptr<std::remove_pointer_t<HCERTSTORE>, CertStoreCloser>;

struct CertContextFreer {
    void operator()(PCCERT_CONTEXT c) const noexcept { ::CertFreeCertificateContext(c); }
};
using CertContextPtr = std::unique_ptr<const CERT_CONTEXT, CertContextFreer>;

struct X509Freer {
    void operator()(X509* x) const noexcept { X509_free(x); }
};
using X509Ptr = std::unique_ptr<X509, X509Freer>;

// Store properties through which Windows distrusts a root in part. The
// values are fixed by the Windows ABI; older SDKs lack the macros.
inline constexpr DWORD kDisallowedFiletimeProp = 104;  // CERT_DISALLOWED_FILETIME_PROP_ID
inline constexpr DWORD kDisallowedEkuProp = 122;       // CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID

/// Aligned room for a CERT_ENHKEY_USAGE that CryptoAPI reports as @p bytes
/// long: the structure, then the OID pointers and strings it points into.
inline std::vector<CERT_ENHKEY_USAGE> enhkey_usage_buffer(DWORD bytes) {
    return std::vector<CERT_ENHKEY_USAGE>(bytes / sizeof(CERT_ENHKEY_USAGE) + 1);
}

inline DWORD byte_size(const std::vector<CERT_ENHKEY_USAGE>& buf) noexcept {
    return static_cast<DWORD>(buf.size() * sizeof(CERT_ENHKEY_USAGE));
}

/// Whether @p usage names TLS server authentication or any purpose.
inline bool names_server_auth(const CERT_ENHKEY_USAGE& usage) noexcept {
    for (DWORD i = 0; i < usage.cUsageIdentifier; ++i) {
        const char* oid = usage.rgpszUsageIdentifier[i];
        if (oid != nullptr && (std::strcmp(oid, szOID_PKIX_KP_SERVER_AUTH) == 0 ||
                               std::strcmp(oid, szOID_ANY_ENHANCED_KEY_USAGE) == 0)) {
            return true;
        }
    }
    return false;
}

/**
 * @brief Whether Windows lets @p cert vouch for TLS servers.
 *
 * CertGetEnhancedKeyUsage intersects the usage property that Microsoft's
 * root program or an administrator set on the store entry with the
 * certificate's own EKU extension. The result must name server
 * authentication or any purpose. An empty result means every purpose when
 * neither exists (CRYPT_E_NOT_FOUND) and none otherwise; a usage that
 * cannot be read counts as none.
 */
inline bool windows_allows_server_auth(PCCERT_CONTEXT cert) {
    DWORD bytes = 0;
    if (!::CertGetEnhancedKeyUsage(cert, 0, nullptr, &bytes)) return false;
    auto usage = enhkey_usage_buffer(bytes);
    bytes = byte_size(usage);
    if (!::CertGetEnhancedKeyUsage(cert, 0, usage.data(), &bytes)) return false;
    if (usage.front().cUsageIdentifier == 0) {
        return ::GetLastError() == static_cast<DWORD>(CRYPT_E_NOT_FOUND);
    }
    return names_server_auth(usage.front());
}

/**
 * @brief Whether Windows distrusts @p cert in part, in a way that may reach
 *        TLS servers: from a date on (certificates issued after it, a rule
 *        OpenSSL cannot apply, so any such root is left out), or for a list
 *        of purposes that names server authentication or any purpose. A
 *        list that cannot be read counts as naming them.
 */
inline bool windows_distrusts_in_part(PCCERT_CONTEXT cert) {
    DWORD bytes = 0;
    if (::CertGetCertificateContextProperty(cert, kDisallowedFiletimeProp, nullptr, &bytes)) {
        return true;
    }
    bytes = 0;
    if (!::CertGetCertificateContextProperty(cert, kDisallowedEkuProp, nullptr, &bytes)) {
        return false;  // no list
    }
    std::vector<BYTE> encoded(bytes);
    if (encoded.empty() ||
        !::CertGetCertificateContextProperty(cert, kDisallowedEkuProp, encoded.data(), &bytes)) {
        return true;
    }
    // The list is encoded like the EKU extension. The structure is named by
    // its OID: with OpenSSL included first, the Windows SDK may define the
    // X509_* structure constants only with a WINCRYPT_ prefix.
    DWORD decoded = 0;
    if (!::CryptDecodeObject(X509_ASN_ENCODING, szOID_ENHANCED_KEY_USAGE, encoded.data(), bytes,
                             0, nullptr, &decoded)) {
        return true;
    }
    auto usage = enhkey_usage_buffer(decoded);
    decoded = byte_size(usage);
    if (!::CryptDecodeObject(X509_ASN_ENCODING, szOID_ENHANCED_KEY_USAGE, encoded.data(), bytes,
                             0, usage.data(), &decoded)) {
        return true;
    }
    return names_server_auth(usage.front());
}

/// Whether @p store holds @p cert itself.
inline bool windows_store_holds(HCERTSTORE store, PCCERT_CONTEXT cert) {
    const CertContextPtr found(::CertFindCertificateInStore(
        store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_EXISTING, cert, nullptr));
    return found != nullptr;
}

/// Drops whatever OpenSSL queued on this thread during its lifetime.
class OpenSslErrorScope {
public:
    OpenSslErrorScope() noexcept { ERR_set_mark(); }
    ~OpenSslErrorScope() { ERR_pop_to_mark(); }
    OpenSslErrorScope(const OpenSslErrorScope&) = delete;
    OpenSslErrorScope& operator=(const OpenSslErrorScope&) = delete;
};

/**
 * @brief Adds to @p trust each certificate in @p roots that Windows trusts
 *        for TLS servers; returns how many it handed over.
 *
 * Left out: a certificate also in @p distrusted (Windows' "Untrusted
 * Certificates"), one Windows distrusts in part (windows_distrusts_in_part),
 * one whose usage excludes TLS servers (windows_allows_server_auth), and one
 * OpenSSL cannot parse. OpenSSL still applies its own checks, such as the
 * validity period and key strength, when it builds a chain. Both stores
 * must be open.
 */
inline std::size_t add_windows_roots(X509_STORE* trust, HCERTSTORE roots,
                                     HCERTSTORE distrusted) {
    const OpenSslErrorScope errors;  // a certificate that is skipped is not an error
    std::size_t added = 0;
    // CertEnumCertificatesInStore frees the context it is given, so each one
    // is released into the call that moves past it.
    for (CertContextPtr cert(::CertEnumCertificatesInStore(roots, nullptr)); cert;
         cert.reset(::CertEnumCertificatesInStore(roots, cert.release()))) {
        if (cert->cbCertEncoded > static_cast<DWORD>(LONG_MAX) ||
            windows_store_holds(distrusted, cert.get()) ||
            windows_distrusts_in_part(cert.get()) ||
            !windows_allows_server_auth(cert.get())) {
            continue;
        }
        const unsigned char* der = cert->pbCertEncoded;
        const X509Ptr x509(d2i_X509(nullptr, &der, static_cast<long>(cert->cbCertEncoded)));
        if (x509 && X509_STORE_add_cert(trust, x509.get()) == 1) ++added;  // the store takes a reference
    }
    return added;
}

/**
 * @brief Adds the current user's ROOT store, which includes the machine's,
 *        to @p trust as add_windows_roots() filters it, the Disallowed
 *        store standing for the distrusted certificates. Both stores are
 *        opened read-only. Returns how many roots it handed over; 0, and
 *        nothing added, when either store cannot be opened, so the client
 *        fails closed.
 */
inline std::size_t add_windows_system_roots(X509_STORE* trust) {
    constexpr DWORD kFlags = CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG;
    const CertStorePtr roots(::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, kFlags, L"ROOT"));
    const CertStorePtr distrusted(
        ::CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, kFlags, L"Disallowed"));
    if (!roots || !distrusted) return 0;
    return add_windows_roots(trust, roots.get(), distrusted.get());
}
#endif  // _WIN32

inline CtxPtr make_client_ctx(const TlsConfig& cfg) {
    ensure_openssl_initialized();
    CtxPtr ctx(SSL_CTX_new(TLS_client_method()));
    if (!ctx) throw std::runtime_error(openssl_last_error("SSL_CTX_new client"));
    apply_tls13_only(ctx.get());

    // The server is verified unless the caller opts out explicitly. A
    // missing CA used to switch verification off silently (NKX-AUD-012);
    // it now means the default trust store, as documented: OpenSSL's, and
    // on Windows also the system's (Review TLS-8).
    if (cfg.insecure_skip_verify) {
        if (cfg.ca_pem_path) {
            throw std::runtime_error(
                "TLS client: insecure_skip_verify contradicts ca_pem_path");
        }
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);
    } else {
        if (cfg.ca_pem_path) {
            if (SSL_CTX_load_verify_locations(ctx.get(),
                                              cfg.ca_pem_path->c_str(),
                                              nullptr) != 1) {
                throw std::runtime_error(openssl_last_error("load client CA bundle"));
            }
        } else {
            if (SSL_CTX_set_default_verify_paths(ctx.get()) != 1) {
                throw std::runtime_error(openssl_last_error("load the default trust store"));
            }
#ifdef _WIN32
            add_windows_system_roots(SSL_CTX_get_cert_store(ctx.get()));
#endif
        }
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_verify_depth(ctx.get(), 4);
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

inline bool is_ip_literal(const std::string& name) {
    ASN1_OCTET_STRING* ip = a2i_IPADDRESS(name.c_str());  // OpenSSL's own parser
    ERR_clear_error();
    const bool literal = ip != nullptr;
    ASN1_OCTET_STRING_free(ip);
    return literal;
}

/**
 * @brief Sends @p name as SNI (DNS names only, RFC 6066) and, when
 *        @p verify, makes the handshake fail unless the server certificate
 *        matches it (RFC 6125): an IP literal must match an iPAddress SAN,
 *        anything else a DNS name, with no partial-label wildcards.
 *
 * X509_VERIFY_PARAM_set1_host / set1_ip_asc via SSL_get0_param() compile
 * without warnings on OpenSSL 3.x and 4.x; OpenSSL 4 deprecates
 * SSL_set1_host.
 */
inline void set_peer_name(SSL* ssl, const std::string& name, bool verify) {
    const bool ip = is_ip_literal(name);
    if (!ip && SSL_set_tlsext_host_name(ssl, name.c_str()) != 1) {
        throw std::runtime_error(openssl_last_error("TLS: SNI name \"" + name + "\""));
    }
    if (!verify) return;
    X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
    int ok = 0;
    if (ip) {
        ok = X509_VERIFY_PARAM_set1_ip_asc(param, name.c_str());
    } else {
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        ok = X509_VERIFY_PARAM_set1_host(param, name.data(), name.size());
    }
    if (ok != 1) {
        throw std::runtime_error(openssl_last_error("TLS: cannot verify the server as \"" +
                                                    name + "\""));
    }
}

} // namespace detail

class TcpTlsTransport;

/**
 * @brief Listens on a TCP port and produces TcpTlsTransport instances per
 *        accepted connection. Owns the SSL_CTX shared across accepts.
 *
 * Threads: accept() may run on several threads at once (it only reads the
 * acceptor's state); close() and destruction must not race with it.
 */
class TlsAcceptor {
public:
    TlsAcceptor(const std::string& bind_host, uint16_t port,
                const TlsConfig& cfg)
        : ctx_(detail::make_server_ctx(cfg)),
          listen_sock_(detail::tcp_listen(bind_host, port)),
          local_port_(detail::bound_port(listen_sock_)),
          local_address_(detail::bound_address(listen_sock_)),
          handshake_timeout_(cfg.handshake_timeout),
          limits_(detail::DataLimits::of(cfg)) {}

    TlsAcceptor(const TlsAcceptor&) = delete;
    TlsAcceptor& operator=(const TlsAcceptor&) = delete;

    uint16_t local_port() const { return local_port_; }

    /// Numeric address and port actually bound, e.g. "[::]:4433" for every
    /// interface (IPv4 clients included) or "127.0.0.1:4433".
    const std::string& local_address() const noexcept { return local_address_; }

    /// How long accept() pauses before it throws TlsAcceptorBusy.
    static constexpr std::chrono::milliseconds kBusyBackoff{100};

    /**
     * @brief Waits for the next client, then runs the TLS handshake with it
     *        within TlsConfig::handshake_timeout. Returns a transport bound
     *        to @p sess. TlsConfig::connection_timeout, when set, starts
     *        for each client as soon as it is accepted.
     *
     * @throws TlsConnectionError (TlsTimeoutError for a client that stalls)
     *         when this one client fails. The acceptor is unaffected and
     *         the client's socket is already closed: log it and call
     *         accept() again.
     * @throws TlsAcceptorBusy, also a TlsConnectionError, when accept()
     *         runs out of descriptors or buffers. accept() has paused for
     *         kBusyBackoff first, so a caller that simply logs it and calls
     *         accept() again does not spin; the condition passes once
     *         connections close.
     *
     * Any other exception means the listening socket itself failed.
     */
    TcpTlsTransport accept(Session& sess);

    void close() noexcept { listen_sock_.reset(); }

private:
    detail::CtxPtr ctx_;
    detail::Socket listen_sock_;
    uint16_t local_port_ = 0;
    std::string local_address_;
    std::chrono::milliseconds handshake_timeout_;
    detail::DataLimits limits_;
};

/**
 * @brief One TLS connection carrying length-prefixed frames.
 *
 * Threads: use each transport from one thread at a time; send() and
 * receive_blocking() share one SSL object, which OpenSSL does not allow to
 * be driven from two threads at once.
 */
class TcpTlsTransport {
public:
    /**
     * @brief Client-side: connect to host:port, perform TLS 1.3 handshake.
     *
     * Every resource is a member that owns itself, so if the handshake (or
     * anything else in the body) throws, the socket is closed as well
     * (NKX-AUD-013: the raw descriptor used to leak).
     *
     * The server must present a certificate that chains to ca_pem_path (or
     * the default trust store) and matches sni_hostname, or @p host when
     * that is empty, unless cfg.insecure_skip_verify is set.
     *
     * @throws TlsConnectionError (TlsTimeoutError when connect_timeout or
     *         handshake_timeout expires) if the connection cannot be made
     *         or the server cannot be verified.
     *
     * TlsConfig::connection_timeout, when set, starts once TCP is connected.
     */
    TcpTlsTransport(Session& sess,
                    const std::string& host, uint16_t port,
                    const TlsConfig& cfg)
        : sess_(&sess),
          ctx_(detail::make_client_ctx(cfg)),
          sock_(detail::tcp_connect(host, port, cfg.connect_timeout)),
          ssl_(detail::new_ssl(ctx_.get(), sock_)),
          limits_(detail::DataLimits::of(cfg)),
          connection_deadline_(detail::deadline_after(cfg.connection_timeout)) {
        // The name the caller dialled is checked unless another is given:
        // a CA without --sni used to accept any certificate it had signed
        // (NKX-AUD-012).
        const bool verify = !cfg.insecure_skip_verify;
        detail::set_peer_name(ssl_.get(),
                              cfg.sni_hostname.empty() ? host : cfg.sni_hostname,
                              verify);

        detail::run_handshake(ssl_.get(), sock_, /*server=*/false,
                              cfg.handshake_timeout, connection_deadline_,
                              host + ":" + std::to_string(port));

        // SSL_VERIFY_PEER already fails the handshake on a bad chain or
        // name; this also refuses a handshake that ended without one.
        if (verify && (SSL_get0_peer_certificate(ssl_.get()) == nullptr ||
                       SSL_get_verify_result(ssl_.get()) != X509_V_OK)) {
            throw TlsConnectionError("TLS: the server certificate of " + host +
                                     " was not verified");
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
            limits_ = other.limits_;
            connection_deadline_ = other.connection_deadline_;
        }
        return *this;
    }

    /// Each frame travels as a 4-byte big-endian length, then the frame.
    static constexpr std::size_t kLengthPrefix = 4;
    /// Largest DATA payload (AAD plus ciphertext) one frame carries: one
    /// Nocturne packet, which the CLI caps at 2 MiB (MAX_PACKET_FILE_SIZE).
    static constexpr std::size_t kMaxPayload = 2u * 1024u * 1024u;
    /// A DATA frame's fixed fields: type 1, flags 1, session id 4, sequence
    /// number 8, then the AAD and ciphertext lengths, 4 each.
    static constexpr std::size_t kDataFrameOverhead = 1 + 1 + 4 + 8 + 4 + 4;
    /// Largest frame either side accepts, prefix excluded: one packet in a
    /// DATA frame. It was 16 MiB, eight times that (Review TLS-2).
    static constexpr std::size_t kMaxFrameSize = kMaxPayload + kDataFrameOverhead;

    /// True if a DATA frame with @p aad_size bytes of AAD and @p ct_size
    /// bytes of ciphertext fits in one frame. Check it before
    /// Session::make_data(), which uses up a sequence number (see send()).
    static constexpr bool fits(std::size_t aad_size, std::size_t ct_size) noexcept {
        return aad_size <= kMaxPayload && ct_size <= kMaxPayload - aad_size;
    }

    bool is_open() const noexcept { return ssl_ != nullptr; }

    /// The OS socket, for inspecting socket options. Reading or writing
    /// through it bypasses TLS and corrupts the stream.
    detail::native_socket native_handle() const noexcept { return sock_.get(); }

    /**
     * @brief Serialize @p f, number it, prefix with 4-byte BE length, push
     *        over TLS. Keeps a DATA frame in the Session for retry
     *        accounting (consistent with MemoryTransport::send).
     *
     * The prefix is written into headroom that serialize_frame() reserves,
     * so the payload is copied once and the frame leaves in one SSL_write:
     * one TLS record (up to 16 KiB), not a 4-byte record followed by the
     * rest. The retry queue then gets that buffer without the prefix: the
     * serialized frame, as MemoryTransport stores it, so due_retries()
     * output parses with parse_frame() whatever the transport.
     *
     * The frame takes its sequence number (Session::stamp) only once
     * nothing but the write can fail, so a refused frame leaves no gap and
     * the next frame on this Session is still in sequence (NKX014-R1). A
     * failed write closes the transport; the Session belongs to that
     * connection, so give the next connection a fresh one.
     *
     * @return the sequence number the frame went out with; 0 for an ACK
     *         or NAK.
     * @throws std::length_error for a DATA payload over kMaxPayload (see
     *         fits()), before anything is serialized or written and before
     *         the frame takes a number (the peer would refuse the frame).
     *         The connection stays usable.
     * @throws TlsTimeoutError if the frame is not written within
     *         frame_timeout of the call, however the peer paces its reads,
     *         or the connection time limit runs out; the transport is then
     *         closed. Other failures throw TlsConnectionError.
     */
    uint64_t send(const Frame& f) {
        if (!is_open()) throw std::runtime_error("TLS send on closed transport");
        check_connection_deadline();
        // Only a DATA frame carries a payload. It is measured before
        // serialize_frame() copies it, whose 32-bit length fields would
        // also wrap past 4 GiB (Review TLS-10).
        if (static_cast<FrameType>(f.header.type) == FrameType::DATA && f.data &&
            !fits(f.data->aad.size(), f.data->ciphertext.size())) {
            const std::size_t payload = f.data->aad.size() + f.data->ciphertext.size();
            // Nothing is written and no number is spent (stamp() comes
            // later), so the connection stays in step and usable.
            throw std::length_error("TLS frame payload of " + std::to_string(payload) +
                                    " bytes exceeds the " + std::to_string(kMaxPayload) +
                                    "-byte cap");
        }
        // Any other frame is sized from its fields too, before it is copied
        // (NKX014-R5).
        if (const std::size_t size = serialized_size(f); size > kMaxFrameSize) {
            throw std::length_error("TLS frame of " + std::to_string(size) +
                                    " bytes exceeds the " + std::to_string(kMaxFrameSize) +
                                    "-byte cap");
        }
        Bytes wire = serialize_frame(f, kLengthPrefix);
        const std::size_t n = wire.size() - kLengthPrefix;  // at most kMaxFrameSize
        // Numbered here, not in Session::make_*: a number spent on a frame
        // that was refused or sent later left a gap the peer could never
        // see filled (NKX014-R1).
        const uint64_t seq = sess_->stamp(wire, kLengthPrefix);
        wire[0] = static_cast<uint8_t>((n >> 24) & 0xFF);
        wire[1] = static_cast<uint8_t>((n >> 16) & 0xFF);
        wire[2] = static_cast<uint8_t>((n >> 8) & 0xFF);
        wire[3] = static_cast<uint8_t>(n & 0xFF);

        write_all(wire.data(), wire.size(), within(limits_.frame));
        // The prefix belongs to this transport, not to the frame: the retry
        // queue keeps the serialized frame, as MemoryTransport does, so
        // due_retries() output parses with parse_frame() (Review TLS-5).
        // Dropping it moves the frame forward within its own buffer: no
        // second allocation.
        wire.erase(wire.begin(), wire.begin() + static_cast<Bytes::difference_type>(kLengthPrefix));
        sess_->track_sent(std::move(wire));  // Last use: hand the buffer over.
        return seq;
    }

    /**
     * @brief Write a frame from Session::due_retries() again, unchanged: the
     *        same bytes under the same sequence number, as
     *        MemoryTransport::pump_retries() does. It is neither numbered nor
     *        kept for retry again; the retry queue counted the attempt.
     *
     * @throws std::length_error for a frame over kMaxFrameSize, before
     *         anything is written. Otherwise as send(): TlsTimeoutError for a
     *         frame not written within frame_timeout, TlsConnectionError for
     *         other failures; both close the transport.
     */
    void resend(const Bytes& frame) {
        if (!is_open()) throw std::runtime_error("TLS resend on closed transport");
        check_connection_deadline();
        const std::size_t n = frame.size();
        if (n > kMaxFrameSize) {
            throw std::length_error("TLS frame of " + std::to_string(n) + " bytes exceeds the " +
                                    std::to_string(kMaxFrameSize) + "-byte cap");
        }
        // One buffer, so the frame still leaves in one SSL_write. The copy
        // is ciphertext, and the queue keeps its own bytes for later resends.
        Bytes wire;
        wire.reserve(kLengthPrefix + n);
        wire.push_back(static_cast<uint8_t>((n >> 24) & 0xFF));
        wire.push_back(static_cast<uint8_t>((n >> 16) & 0xFF));
        wire.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
        wire.push_back(static_cast<uint8_t>(n & 0xFF));
        wire.insert(wire.end(), frame.begin(), frame.end());
        write_all(wire.data(), wire.size(), within(limits_.frame));
    }

    /**
     * @brief Block until one full frame is received and parsed. Returns
     *        std::nullopt on clean peer close (or on a closed transport).
     *
     * Two fixed deadlines bound the call however the peer paces its bytes
     * (Review TLS-1): the next frame must start within io_timeout of the
     * call, and once its first byte is in, the whole frame must arrive
     * within frame_timeout. Bytes of a TLS record that yield none of the
     * frame yet do not count as a start.
     *
     * @throws TlsTimeoutError when no frame starts within io_timeout; the
     *         transport stays open, so the call can be repeated. Every
     *         other failure (a frame over kMaxFrameSize, one not complete
     *         within frame_timeout or that does not parse, the connection
     *         time limit, a reset, a TLS error) closes the transport and
     *         throws TlsConnectionError (TlsTimeoutError for a time limit).
     */
    std::optional<Frame> receive_blocking() {
        if (!is_open()) return std::nullopt;
        check_connection_deadline();

        // For the next frame to start; read_exact() replaces it with the
        // frame's own deadline once the first byte is in.
        detail::Deadline deadline = within(limits_.io);
        std::array<uint8_t, kLengthPrefix> hdr{};
        if (!read_exact(hdr.data(), hdr.size(), deadline, /*frame_start=*/true)) {
            return std::nullopt;
        }

        const std::size_t len = (static_cast<uint32_t>(hdr[0]) << 24) |
                                (static_cast<uint32_t>(hdr[1]) << 16) |
                                (static_cast<uint32_t>(hdr[2]) << 8) |
                                static_cast<uint32_t>(hdr[3]);
        // The length is only the peer's claim. It must fit the cap, and the
        // buffer grows with the bytes that actually arrive: a 4-byte header
        // used to allocate (and zero) all of it up front (Review TLS-2).
        if (len > kMaxFrameSize) {
            fail<TlsConnectionError>("TLS frame of " + std::to_string(len) +
                                     " bytes exceeds the " +
                                     std::to_string(kMaxFrameSize) + "-byte cap");
        }

        Bytes raw;
        while (raw.size() < len) {
            const std::size_t off = raw.size();
            const std::size_t step = (std::min)(len - off, kReadChunk);
            grow(raw, off + step, len);
            read_exact(raw.data() + off, step, deadline, /*frame_start=*/false);
        }
        try {
            return parse_frame(raw);
        } catch (const std::bad_alloc&) {
            fail<TlsConnectionError>("TLS receive: out of memory for a frame of " +
                                     std::to_string(len) + " bytes");
        } catch (const std::runtime_error& e) {
            // A peer that sends malformed frames is dropped like any other
            // misbehaving one, so a server can tell it from its own faults.
            fail<TlsConnectionError>(std::string("TLS peer sent a malformed frame: ") +
                                     e.what());
        }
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
    TcpTlsTransport(Session& sess, detail::Socket sock, detail::SslPtr ssl,
                    const detail::DataLimits& limits,
                    const detail::Deadline& connection_deadline) noexcept
        : sess_(&sess),
          sock_(std::move(sock)),
          ssl_(std::move(ssl)),
          limits_(limits),
          connection_deadline_(connection_deadline) {}

    friend class TlsAcceptor;

    // Drops the connection without close_notify, then throws. OpenSSL
    // forbids SSL_shutdown after a fatal error, and after a stall in the
    // middle of a frame the stream position is lost anyway.
    template <class Error>
    [[noreturn]] void fail(const std::string& what) {
        ssl_.reset();
        sock_.reset();
        ctx_.reset();
        throw Error(what);
    }

    /// receive_blocking() reads a frame in steps of at most this much.
    static constexpr std::size_t kReadChunk = 64u * 1024u;

    // Makes @p buf @p size bytes long on its way to @p total: the capacity
    // at most doubles and never passes @p total, so memory follows the
    // bytes received. Out of memory, the half-read frame cannot be
    // finished, so the connection is dropped instead of left out of step.
    void grow(Bytes& buf, std::size_t size, std::size_t total) {
        try {
            if (size > buf.capacity()) {
                buf.reserve((std::min)(total, (std::max)(size, 2 * buf.capacity())));
            }
            buf.resize(size);
        } catch (const std::bad_alloc&) {
            fail<TlsConnectionError>("TLS receive: out of memory for a frame of " +
                                     std::to_string(total) + " bytes");
        }
    }

    // A deadline @p limit from now, cut short by the connection's own.
    detail::Deadline within(std::chrono::milliseconds limit) const {
        return detail::earliest(detail::deadline_after(limit), connection_deadline_);
    }

    // True if @p deadline is the connection's own: running out of it ends
    // the connection, whatever the call was waiting for.
    bool is_connection_deadline(const detail::Deadline& deadline) const noexcept {
        return connection_deadline_ && deadline == connection_deadline_;
    }

    // Past the connection time limit every call fails, even with data
    // already waiting: a peer that keeps the pipe full must not outlive it.
    void check_connection_deadline() {
        if (detail::has_passed(connection_deadline_)) {
            fail<TlsTimeoutError>(connection_limit_text());
        }
    }

    static std::string ms_text(std::chrono::milliseconds d) {
        return std::to_string(d.count()) + " ms";
    }

    std::string connection_limit_text() const {
        return "TLS connection time limit of " + ms_text(limits_.connection) + " reached";
    }

    // Waits, until @p deadline, for what SSL_get_error() asked for.
    bool wait_for_io(int ssl_error, const detail::Deadline& deadline) const {
        return detail::wait_ready(sock_,
                                  ssl_error == SSL_ERROR_WANT_READ
                                      ? detail::Wait::readable
                                      : detail::Wait::writable,
                                  deadline);
    }

    // Writes all of buf; every wait ends at @p deadline.
    void write_all(const uint8_t* buf, size_t len, const detail::Deadline& deadline) {
        for (;;) {
            size_t written = 0;
            ERR_clear_error();
            // Without SSL_MODE_ENABLE_PARTIAL_WRITE this succeeds only once
            // all of buf is written. After WANT_READ / WANT_WRITE it must be
            // repeated with the same arguments, which is what the loop does.
            if (SSL_write_ex(ssl_.get(), buf, len, &written) == 1) return;
            const int sys_error = detail::last_socket_error();
            const int err = SSL_get_error(ssl_.get(), 0);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                if (wait_for_io(err, deadline)) continue;
                fail<TlsTimeoutError>(is_connection_deadline(deadline)
                                          ? connection_limit_text()
                                          : "TLS send: frame not written within " +
                                                ms_text(limits_.frame));
            }
            fail<TlsConnectionError>("TLS send failed: " +
                                     detail::ssl_failure_text(ssl_.get(), err, sys_error));
        }
    }

    // Reads exactly len bytes; every wait ends at @p deadline. With
    // frame_start, @p deadline is the one for the frame to start, and it is
    // replaced by the whole frame's once the first byte is in. Returns false
    // only for a clean close before that byte.
    bool read_exact(uint8_t* buf, size_t len, detail::Deadline& deadline, bool frame_start) {
        size_t off = 0;
        while (off < len) {
            size_t n = 0;
            ERR_clear_error();
            if (SSL_read_ex(ssl_.get(), buf + off, len - off, &n) == 1) {
                // The frame has started: from now on it has frame_timeout in
                // all, however its bytes are paced.
                if (frame_start && off == 0) deadline = within(limits_.frame);
                off += n;
                continue;
            }
            const int sys_error = detail::last_socket_error();
            const int err = SSL_get_error(ssl_.get(), 0);
            const bool between_frames = frame_start && off == 0;
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                if (wait_for_io(err, deadline)) continue;
                if (is_connection_deadline(deadline)) {
                    fail<TlsTimeoutError>(connection_limit_text());
                }
                if (between_frames) {
                    // Nothing of the next frame has arrived: the connection
                    // is intact and the caller may simply wait again.
                    ERR_clear_error();
                    throw TlsTimeoutError("TLS receive: no frame within " +
                                          ms_text(limits_.io));
                }
                fail<TlsTimeoutError>("TLS receive: frame not complete within " +
                                      ms_text(limits_.frame));
            }
            if (err == SSL_ERROR_ZERO_RETURN) {
                // close_notify: a graceful EOF between frames; mid-frame it
                // means the peer truncated us.
                if (between_frames) return false;
                fail<TlsConnectionError>("TLS peer closed the connection mid-frame");
            }
            fail<TlsConnectionError>("TLS receive failed: " +
                                     detail::ssl_failure_text(ssl_.get(), err, sys_error));
        }
        return true;
    }

    // Declaration order is destruction order in reverse: the SSL goes first,
    // then the socket it reads from, then the client's context.
    Session* sess_ = nullptr;
    detail::CtxPtr ctx_;       // client owns its ctx; server side is null
    detail::Socket sock_;
    detail::SslPtr ssl_;       // non-null exactly while the transport is open
    detail::DataLimits limits_{};
    detail::Deadline connection_deadline_;  // empty: no connection time limit
};

inline TcpTlsTransport TlsAcceptor::accept(Session& sess) {
    if (!listen_sock_.valid()) {
        throw std::runtime_error("TLS accept on a closed acceptor");
    }
    struct sockaddr_storage addr{};
    socklen_t addr_len = 0;
    detail::Socket client;
    for (;;) {
        addr_len = sizeof(addr);
        client.reset(::accept(listen_sock_.get(),
                              reinterpret_cast<struct sockaddr*>(&addr), &addr_len));
        if (client.valid()) break;
        const int err = detail::last_socket_error();
        if (detail::accept_error_is_transient(err)) continue;
        if (detail::accept_error_is_exhaustion(err)) {
            // The listening socket is fine: pause rather than fail it, so a
            // brief shortage does not end a server (Review TLS-9).
            std::this_thread::sleep_for(kBusyBackoff);
            throw TlsAcceptorBusy("TLS accept() is out of resources: " +
                                  detail::socket_error_text(err) + "; paused " +
                                  std::to_string(kBusyBackoff.count()) + " ms");
        }
        throw std::runtime_error("TLS accept() failed: " + detail::socket_error_text(err));
    }
    // The client's whole time budget, handshake included, starts now.
    const detail::Deadline connection_deadline = detail::deadline_after(limits_.connection);
    const std::string peer =
        detail::endpoint_text(reinterpret_cast<const struct sockaddr*>(&addr), addr_len);

    // From here on every failure belongs to this client. The locals own the
    // socket and the SSL, so throwing closes them; the acceptor is untouched.
    detail::set_nonblocking(client);
    detail::set_nodelay(client);
    detail::SslPtr ssl = detail::new_ssl(ctx_.get(), client);
    detail::run_handshake(ssl.get(), client, /*server=*/true, handshake_timeout_,
                          connection_deadline, peer);
    return TcpTlsTransport(sess, std::move(client), std::move(ssl), limits_,
                           connection_deadline);
}

} // namespace tls
} // namespace transport
} // namespace nocturne
