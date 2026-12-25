// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include "net.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace pf::net {
namespace {

#if defined(_WIN32)
constexpr std::intptr_t kInvalidHandle = static_cast<std::intptr_t>(INVALID_SOCKET);

void ensure_winsock() {
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA data{};
        (void)::WSAStartup(MAKEWORD(2, 2), &data);
    });
}

std::string error_text(int code) {
    switch (code) {
        case WSAETIMEDOUT: return "the peer did not answer before the deadline";
        case WSAECONNRESET: return "the peer reset the connection";
        case WSAECONNREFUSED: return "the peer refused the connection";
        case WSAENOTCONN: return "the socket is not connected";
        case WSAESHUTDOWN: return "the socket was shut down";
        case WSAEINTR: return "the operation was interrupted";
        case WSAENOBUFS: return "the socket buffer is exhausted";
        case WSAEMFILE: return "the process is out of socket handles";
        default: return "socket error " + std::to_string(code);
    }
}
#else
constexpr std::intptr_t kInvalidHandle = -1;

void ensure_winsock() {}

std::string error_text(int code) {
    switch (code) {
        case ETIMEDOUT: return "the peer did not answer before the deadline";
        case ECONNRESET: return "the peer reset the connection";
        case ECONNREFUSED: return "the peer refused the connection";
        case ENOTCONN: return "the socket is not connected";
        case EINTR: return "the operation was interrupted";
        case ENOBUFS: return "the socket buffer is exhausted";
        case EMFILE: return "the process is out of socket handles";
        default: return std::string("socket error ") + std::strerror(code);
    }
}
#endif

using Clock = std::chrono::steady_clock;

/// How often a waiting call looks at its stop flag.
constexpr std::int64_t kSliceMs = 50;
/// What a call that sends may still take after the stop flag was set.
constexpr std::int64_t kStopGraceMs = 1000;
/// How long the last answer may take to reach a peer that is still sending.
constexpr std::uint32_t kCloseWaitMs = 1000;
constexpr std::size_t kMaxChunk = 1u << 20;

int last_error() noexcept {
#if defined(_WIN32)
    return ::WSAGetLastError();
#else
    return errno;
#endif
}

/// The call would have had to wait, or was interrupted: it is repeated.
bool must_wait(int code) noexcept {
#if defined(_WIN32)
    return code == WSAEWOULDBLOCK || code == WSAEINTR;
#else
    return code == EAGAIN || code == EINTR;
#endif
}

/// Every socket of the fabric waits through poll and is not handed to child processes.
bool prepare_socket(std::intptr_t handle) noexcept {
#if defined(_WIN32)
    (void)::SetHandleInformation(reinterpret_cast<HANDLE>(handle), HANDLE_FLAG_INHERIT, 0);
    u_long enable = 1;
    return ::ioctlsocket(static_cast<SOCKET>(handle), static_cast<long>(FIONBIO), &enable) == 0;
#else
    const int descriptor = static_cast<int>(handle);
    (void)::fcntl(descriptor, F_SETFD, FD_CLOEXEC);
    const int flags = ::fcntl(descriptor, F_GETFL, 0);
    return flags >= 0 && ::fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

void send_without_delay(std::intptr_t handle) noexcept {
#if defined(_WIN32)
    const char enable = 1;
    (void)::setsockopt(static_cast<SOCKET>(handle), IPPROTO_TCP, TCP_NODELAY, &enable,
                       sizeof(enable));
#else
    const int enable = 1;
    (void)::setsockopt(static_cast<int>(handle), IPPROTO_TCP, TCP_NODELAY, &enable,
                       sizeof(enable));
#endif
}

/// True when the next call on the socket will not have to wait, also because of an error.
bool poll_once(std::intptr_t handle, bool writing, std::int64_t milliseconds) {
    const int timeout = static_cast<int>(milliseconds);
#if defined(_WIN32)
    WSAPOLLFD entry{};
    entry.fd = static_cast<SOCKET>(handle);
    entry.events = static_cast<short>(writing ? POLLOUT : POLLIN);
    const int result = ::WSAPoll(&entry, 1, timeout);
#else
    pollfd entry{};
    entry.fd = static_cast<int>(handle);
    entry.events = static_cast<short>(writing ? POLLOUT : POLLIN);
    const int result = ::poll(&entry, 1, timeout);
#endif
    if (result < 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return result > 0;
}

/// The waiting of one call: the bound covers all of it.
class Waiter {
public:
    Waiter(std::intptr_t handle, bool writing, const Wait& wait)
        : handle_(handle),
          writing_(writing),
          wait_(wait),
          end_(Clock::now() + std::chrono::milliseconds(wait.deadline_ms)) {}

    [[nodiscard]] VoidResult until_ready() {
        for (;;) {
            const auto now = Clock::now();
            if (wait_.cancelled != nullptr && wait_.cancelled->load()) {
                if (!grace_end_.has_value()) {
                    grace_end_ = now + std::chrono::milliseconds(writing_ ? kStopGraceMs : 0);
                }
                if (now >= *grace_end_) {
                    return make_error(StatusCode::NotReady, "the connection was told to stop");
                }
            }
            std::int64_t slice = kSliceMs;
            if (wait_.deadline_ms != 0) {
                if (now >= end_) {
                    return make_error(StatusCode::TransportError,
                                      "the peer did not answer before the deadline");
                }
                const auto left =
                    std::chrono::duration_cast<std::chrono::milliseconds>(end_ - now).count();
                slice = std::min<std::int64_t>(slice, left + 1);
            }
            if (poll_once(handle_, writing_, slice)) {
                return VoidResult{};
            }
        }
    }

private:
    std::intptr_t handle_;
    bool writing_;
    Wait wait_;
    Clock::time_point end_;
    std::optional<Clock::time_point> grace_end_;
};

/// The address a name stands for decides, not its spelling.
bool resolves_to_loopback(const sockaddr* address) noexcept {
    if (address->sa_family == AF_INET) {
        sockaddr_in in4{};
        std::memcpy(&in4, address, sizeof(in4));
        return (ntohl(in4.sin_addr.s_addr) >> 24) == 127u;
    }
    if (address->sa_family == AF_INET6) {
        sockaddr_in6 in6{};
        std::memcpy(&in6, address, sizeof(in6));
        std::uint8_t bytes[16] = {};
        static_assert(sizeof(in6.sin6_addr) == sizeof(bytes));
        std::memcpy(bytes, &in6.sin6_addr, sizeof(bytes));
        for (std::size_t i = 0; i + 1 < sizeof(bytes); ++i) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return bytes[15] == 1;
    }
    return false;
}

/// Connects one prepared socket. Returns 0, the error of the platform, or an empty value when
/// \p end came first.
std::optional<int> connect_before(std::intptr_t handle, const addrinfo& candidate,
                                  const std::optional<Clock::time_point>& end) {
#if defined(_WIN32)
    const int started = ::connect(static_cast<SOCKET>(handle), candidate.ai_addr,
                                  static_cast<int>(candidate.ai_addrlen));
    const int code = started == 0 ? 0 : last_error();
    const bool pending = code == WSAEWOULDBLOCK;
#else
    const int started =
        ::connect(static_cast<int>(handle), candidate.ai_addr, candidate.ai_addrlen);
    const int code = started == 0 ? 0 : last_error();
    const bool pending = code == EINPROGRESS || code == EINTR;
#endif
    if (!pending) {
        return code;
    }
    for (;;) {
        const bool ready = poll_once(handle, true, kSliceMs);
        int error = 0;
        socklen_t length = sizeof(error);
#if defined(_WIN32)
        const int asked = ::getsockopt(static_cast<SOCKET>(handle), SOL_SOCKET, SO_ERROR,
                                       reinterpret_cast<char*>(&error), &length);
#else
        const int asked =
            ::getsockopt(static_cast<int>(handle), SOL_SOCKET, SO_ERROR, &error, &length);
#endif
        if (asked != 0) {
            return last_error();
        }
        if (ready || error != 0) {
            return error;
        }
        if (end.has_value() && Clock::now() >= *end) {
            return std::nullopt;
        }
    }
}

}  // namespace

Socket::~Socket() {
    close();
}

Socket::Socket(Socket&& other) noexcept : handle_(other.handle_) {
    other.handle_ = kInvalidHandle;
}

Socket& Socket::operator=(Socket&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        other.handle_ = kInvalidHandle;
    }
    return *this;
}

bool Socket::valid() const noexcept {
    return handle_ != kInvalidHandle && handle_ != 0;
}

std::intptr_t Socket::release() noexcept {
    const std::intptr_t handle = handle_;
    handle_ = kInvalidHandle;
    return handle;
}

void Socket::close() noexcept {
    if (!valid()) {
        return;
    }
    const std::intptr_t handle = handle_;
    handle_ = kInvalidHandle;
#if defined(_WIN32)
    (void)::closesocket(static_cast<SOCKET>(handle));
#else
    (void)::close(static_cast<int>(handle));
#endif
}

std::string Socket::describe_peer(std::intptr_t handle) {
    if (handle == kInvalidHandle) {
        return "<closed>";
    }
    sockaddr_storage storage{};
    socklen_t length = sizeof(storage);
#if defined(_WIN32)
    if (::getpeername(static_cast<SOCKET>(handle), reinterpret_cast<sockaddr*>(&storage),
                      &length) != 0) {
        return "<unknown>";
    }
#else
    if (::getpeername(static_cast<int>(handle), reinterpret_cast<sockaddr*>(&storage), &length) !=
        0) {
        return "<unknown>";
    }
#endif
    char text[INET6_ADDRSTRLEN] = {};
    if (storage.ss_family == AF_INET) {
        const auto* in4 = reinterpret_cast<const sockaddr_in*>(&storage);
        (void)::inet_ntop(AF_INET, &in4->sin_addr, text, sizeof(text));
        return std::string(text) + ":" + std::to_string(ntohs(in4->sin_port));
    }
    const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&storage);
    (void)::inet_ntop(AF_INET6, &in6->sin6_addr, text, sizeof(text));
    return std::string("[") + text + "]:" + std::to_string(ntohs(in6->sin6_port));
}

Listener::Listener(Socket socket) : socket_(std::move(socket)) {
    if (!socket_.valid()) {
        return;
    }
    sockaddr_storage storage{};
    socklen_t length = sizeof(storage);
#if defined(_WIN32)
    if (::getsockname(static_cast<SOCKET>(socket_.handle()),
                      reinterpret_cast<sockaddr*>(&storage), &length) == 0) {
#else
    if (::getsockname(static_cast<int>(socket_.handle()),
                      reinterpret_cast<sockaddr*>(&storage), &length) == 0) {
#endif
        if (storage.ss_family == AF_INET) {
            const auto* in4 = reinterpret_cast<const sockaddr_in*>(&storage);
            char text[INET_ADDRSTRLEN] = {};
            (void)::inet_ntop(AF_INET, &in4->sin_addr, text, sizeof(text));
            address_ = text;
            port_ = ntohs(in4->sin_port);
        } else if (storage.ss_family == AF_INET6) {
            const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&storage);
            char text[INET6_ADDRSTRLEN] = {};
            (void)::inet_ntop(AF_INET6, &in6->sin6_addr, text, sizeof(text));
            address_ = text;
            port_ = ntohs(in6->sin6_port);
        }
    }
}

Result<Socket> Listener::accept_one(const std::atomic<bool>& stopping) const {
    if (!socket_.valid()) {
        return make_error(StatusCode::NotReady, "the listener is closed");
    }
    for (;;) {
        auto waited = Waiter(socket_.handle(), false, Wait{0, &stopping}).until_ready();
        if (!waited.ok()) {
            return waited.status();
        }
#if defined(_WIN32)
        const SOCKET accepted =
            ::accept(static_cast<SOCKET>(socket_.handle()), nullptr, nullptr);
        if (accepted != INVALID_SOCKET) {
            Socket socket(static_cast<std::intptr_t>(accepted));
            if (!prepare_socket(socket.handle())) {
                continue;
            }
            send_without_delay(socket.handle());
            return socket;
        }
        const int code = last_error();
        const bool peer_left = code == WSAECONNRESET;
        const bool exhausted = code == WSAEMFILE || code == WSAENOBUFS;
#else
        const int accepted = ::accept(static_cast<int>(socket_.handle()), nullptr, nullptr);
        if (accepted >= 0) {
            Socket socket(static_cast<std::intptr_t>(accepted));
            if (!prepare_socket(socket.handle())) {
                continue;
            }
            send_without_delay(socket.handle());
            return socket;
        }
        const int code = last_error();
        const bool peer_left = code == ECONNABORTED || code == EPROTO || code == ENETDOWN ||
                               code == ENETUNREACH || code == EHOSTUNREACH || code == EPERM;
        const bool exhausted =
            code == EMFILE || code == ENFILE || code == ENOBUFS || code == ENOMEM;
#endif
        if (exhausted) {
            std::this_thread::sleep_for(std::chrono::milliseconds(kSliceMs));
        } else if (!peer_left && !must_wait(code)) {
            return make_error(StatusCode::TransportError, error_text(code));
        }
    }
}

bool is_loopback_address(std::string_view address) noexcept {
    if (address == "127.0.0.1" || address == "::1" || address == "localhost") {
        return true;
    }
    // Any address inside 127.0.0.0/8 is loopback.
    if (address.size() >= 4 && address.substr(0, 4) == "127.") {
        return true;
    }
    return false;
}

Result<Listener> listen_on(std::string_view address, std::uint16_t port, std::uint32_t backlog,
                           bool allow_non_loopback) {
    ensure_winsock();
    if (!allow_non_loopback && !is_loopback_address(address)) {
        return make_error(StatusCode::Unauthorized,
                          "'" + std::string(address) +
                              "' is not a loopback address; binding a fabric node to a routable "
                              "interface requires the explicit override");
    }
    if (backlog == 0) {
        backlog = 8;
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;
    addrinfo* resolved = nullptr;
    const std::string port_text = std::to_string(port);
    const std::string address_text(address);
    if (::getaddrinfo(address_text.c_str(), port_text.c_str(), &hints, &resolved) != 0 ||
        resolved == nullptr) {
        return make_error(StatusCode::InvalidArgument,
                          "cannot resolve '" + address_text + "'");
    }

    Socket listener;
    int failure = 0;
    bool routable = false;
    for (addrinfo* candidate = resolved; candidate != nullptr; candidate = candidate->ai_next) {
        if (!allow_non_loopback && !resolves_to_loopback(candidate->ai_addr)) {
            routable = true;
            continue;
        }
#if defined(_WIN32)
        const SOCKET handle =
            ::socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
        if (handle == INVALID_SOCKET) {
            failure = last_error();
            continue;
        }
        Socket socket(static_cast<std::intptr_t>(handle));
        const char enable = 1;
        (void)::setsockopt(handle, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, &enable, sizeof(enable));
        const bool bound =
            ::bind(handle, candidate->ai_addr, static_cast<int>(candidate->ai_addrlen)) == 0;
#else
        const int handle =
            ::socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
        if (handle < 0) {
            failure = last_error();
            continue;
        }
        Socket socket(static_cast<std::intptr_t>(handle));
        const int enable = 1;
        (void)::setsockopt(handle, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
        const bool bound = ::bind(handle, candidate->ai_addr, candidate->ai_addrlen) == 0;
#endif
        if (!bound || !prepare_socket(socket.handle()) ||
            ::listen(handle, static_cast<int>(backlog)) != 0) {
            failure = last_error();
            continue;
        }
        listener = std::move(socket);
        break;
    }
    ::freeaddrinfo(resolved);
    if (!listener.valid() && routable) {
        return make_error(StatusCode::Unauthorized,
                          "'" + address_text +
                              "' stands for a routable address; binding a fabric node to it "
                              "requires the explicit override");
    }
    if (!listener.valid()) {
        return make_error(StatusCode::TransportError, "could not bind '" + address_text + ":" +
                                                          port_text + "': " + error_text(failure));
    }
    return Listener(std::move(listener));
}

Result<Socket> connect_to(std::string_view address, std::uint16_t port, std::uint32_t attempts,
                          std::uint32_t retry_delay_ms, std::uint32_t deadline_ms) {
    ensure_winsock();
    if (attempts == 0) {
        return make_error(StatusCode::InvalidArgument, "connect attempts must be at least one");
    }
    const std::string address_text(address);
    const std::string port_text = std::to_string(port);
    std::string reason = "no attempt was made";
    std::optional<Clock::time_point> end;
    if (deadline_ms != 0) {
        end = Clock::now() + std::chrono::milliseconds(deadline_ms);
    }
    const auto expired = [&end]() { return end.has_value() && Clock::now() >= *end; };

    std::uint32_t made = 0;
    while (made < attempts && !(made > 0 && expired())) {
        ++made;
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        addrinfo* resolved = nullptr;
        if (::getaddrinfo(address_text.c_str(), port_text.c_str(), &hints, &resolved) != 0 ||
            resolved == nullptr) {
            return make_error(StatusCode::InvalidArgument, "cannot resolve '" + address_text + "'");
        }
        Socket connected;
        for (addrinfo* candidate = resolved; candidate != nullptr; candidate = candidate->ai_next) {
#if defined(_WIN32)
            const SOCKET handle =
                ::socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
            const bool opened = handle != INVALID_SOCKET;
#else
            const int handle =
                ::socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
            const bool opened = handle >= 0;
#endif
            if (!opened) {
                reason = error_text(last_error());
                continue;
            }
            Socket socket(static_cast<std::intptr_t>(handle));
            if (!prepare_socket(socket.handle())) {
                reason = error_text(last_error());
                continue;
            }
            const std::optional<int> outcome = connect_before(socket.handle(), *candidate, end);
            if (!outcome.has_value()) {
                reason = "the peer did not answer before the deadline";
                break;
            }
            if (*outcome != 0) {
                reason = error_text(*outcome);
                continue;
            }
            send_without_delay(socket.handle());
            connected = std::move(socket);
            break;
        }
        ::freeaddrinfo(resolved);
        if (connected.valid()) {
            return connected;
        }
        if (made < attempts && retry_delay_ms > 0 && !expired()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(retry_delay_ms));
        }
    }
    return make_error(StatusCode::TransportError,
                      "could not connect to '" + address_text + ":" + port_text + "' after " +
                          std::to_string(made) + " attempt(s): " + reason);
}

VoidResult wait_readable(std::intptr_t handle, const Wait& wait) {
    if (handle == kInvalidHandle) {
        return make_error(StatusCode::NotReady, "the socket is closed");
    }
    return Waiter(handle, false, wait).until_ready();
}

VoidResult send_all(std::intptr_t handle, const void* data, std::size_t size, const Wait& wait) {
    if (handle == kInvalidHandle) {
        return make_error(StatusCode::NotReady, "the socket is closed");
    }
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    Waiter waiter(handle, true, wait);
    std::size_t sent = 0;
    while (sent < size) {
        const std::size_t chunk = std::min(size - sent, kMaxChunk);
#if defined(_WIN32)
        const int written = ::send(static_cast<SOCKET>(handle),
                                   reinterpret_cast<const char*>(bytes + sent),
                                   static_cast<int>(chunk), 0);
#else
        const ssize_t written =
            ::send(static_cast<int>(handle), bytes + sent, chunk, MSG_NOSIGNAL);
#endif
        if (written > 0) {
            sent += static_cast<std::size_t>(written);
            continue;
        }
        const int code = last_error();
        if (written == 0) {
            return make_error(StatusCode::TransportError, "the connection stopped accepting data");
        }
        if (!must_wait(code)) {
            return make_error(StatusCode::TransportError, error_text(code));
        }
        auto ready = waiter.until_ready();
        if (!ready.ok()) {
            return ready;
        }
    }
    return VoidResult{};
}

VoidResult recv_exact(std::intptr_t handle, void* data, std::size_t size, const Wait& wait,
                      std::size_t& received) {
    received = 0;
    if (handle == kInvalidHandle) {
        return make_error(StatusCode::NotReady, "the socket is closed");
    }
    auto* bytes = static_cast<std::uint8_t*>(data);
    Waiter waiter(handle, false, wait);
    while (received < size) {
        const std::size_t chunk = std::min(size - received, kMaxChunk);
#if defined(_WIN32)
        const int read = ::recv(static_cast<SOCKET>(handle),
                                reinterpret_cast<char*>(bytes + received),
                                static_cast<int>(chunk), 0);
#else
        const ssize_t read = ::recv(static_cast<int>(handle), bytes + received, chunk, 0);
#endif
        if (read > 0) {
            received += static_cast<std::size_t>(read);
            continue;
        }
        const int code = last_error();
        if (read == 0) {
            return make_error(StatusCode::TransportError, "the peer closed the connection");
        }
        if (!must_wait(code)) {
            return make_error(StatusCode::TransportError, error_text(code));
        }
        auto ready = waiter.until_ready();
        if (!ready.ok()) {
            return ready;
        }
    }
    return VoidResult{};
}

void close_politely(Socket& socket, const std::atomic<bool>& cancelled) noexcept {
    if (!socket.valid()) {
        return;
    }
#if defined(_WIN32)
    (void)::shutdown(static_cast<SOCKET>(socket.handle()), SD_SEND);
#else
    (void)::shutdown(static_cast<int>(socket.handle()), SHUT_WR);
#endif
    try {
        char rest[4096];
        std::size_t received = 0;
        const auto end = Clock::now() + std::chrono::milliseconds(kCloseWaitMs);
        while (Clock::now() < end &&
               recv_exact(socket.handle(), rest, sizeof(rest), Wait{kCloseWaitMs, &cancelled},
                          received)
                   .ok()) {
        }
    } catch (...) {
        // Out of memory for a message nobody reads: the socket is closed all the same.
        (void)0;
    }
    socket.close();
}

}  // namespace pf::net
