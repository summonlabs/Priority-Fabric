// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Internal: a thin, explicit socket layer. Every operation reports failure; nothing blocks
// without a deadline that turns into an error rather than a silent hang.

#ifndef PRIORITY_FABRIC_SRC_NET_HPP
#define PRIORITY_FABRIC_SRC_NET_HPP

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "priority_fabric/status.hpp"

namespace pf::net {

/// Owns a socket. Movable, never copyable, closes on destruction.
class Socket {
public:
    Socket() = default;
    explicit Socket(std::intptr_t handle) : handle_(handle) {}
    ~Socket();

    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept;
    Socket& operator=(Socket&& other) noexcept;

    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] std::intptr_t handle() const noexcept { return handle_; }

    /// Releases ownership without closing.
    std::intptr_t release() noexcept;

    void close() noexcept;

    /// Debug socket for this process. Used in diagnostics, never for authority.
    [[nodiscard]] static std::string describe_peer(std::intptr_t handle);

private:
    std::intptr_t handle_ = -1;
};

/// How long one call may wait for the peer.
struct Wait {
    /// Bound on the whole call in milliseconds, 0 = none. It does not start again with every
    /// byte, so a peer that trickles data cannot stretch it.
    std::uint32_t deadline_ms = 0;
    /// Looked at while waiting, so that nobody has to touch a socket another thread uses. A
    /// call that sends still gets a moment to finish.
    const std::atomic<bool>* cancelled = nullptr;
};

/// A bound, listening socket.
class Listener {
public:
    Listener() = default;
    explicit Listener(Socket socket);
    ~Listener() = default;
    Listener(const Listener&) = delete;
    Listener& operator=(const Listener&) = delete;
    Listener(Listener&&) noexcept = default;
    Listener& operator=(Listener&&) noexcept = default;

    [[nodiscard]] bool valid() const noexcept { return socket_.valid(); }
    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    [[nodiscard]] const std::string& address() const noexcept { return address_; }
    [[nodiscard]] std::intptr_t handle() const noexcept { return socket_.handle(); }

    /// Blocks until a connection arrives. A peer that left before it was accepted, or a
    /// moment without free handles, does not end the wait. Returns NotReady once \p stopping
    /// is set, which is how stop() ends the accept loop.
    [[nodiscard]] Result<Socket> accept_one(const std::atomic<bool>& stopping) const;

    /// Only for the thread that accepts, or after it has ended.
    void close() noexcept { socket_.close(); }

private:
    Socket socket_;
    std::uint16_t port_ = 0;
    std::string address_;
};

/// Binds and listens. \p port 0 asks the operating system to choose; the resolved port is
/// reported by Listener::port(). Refuses a non-loopback address unless \p allow_non_loopback.
[[nodiscard]] Result<Listener> listen_on(std::string_view address, std::uint16_t port,
                                         std::uint32_t backlog, bool allow_non_loopback);

/// Connects, retrying while a listener is starting up. \p attempts bounds the retry and
/// \p deadline_ms, when not 0, bounds all attempts together.
[[nodiscard]] Result<Socket> connect_to(std::string_view address, std::uint16_t port,
                                        std::uint32_t attempts, std::uint32_t retry_delay_ms,
                                        std::uint32_t deadline_ms);

/// Waits until there is something to read, which includes the end of the connection.
[[nodiscard]] VoidResult wait_readable(std::intptr_t handle, const Wait& wait);

[[nodiscard]] VoidResult send_all(std::intptr_t handle, const void* data, std::size_t size,
                                  const Wait& wait);

/// Reads exactly \p size bytes or fails. \p received says how many arrived.
[[nodiscard]] VoidResult recv_exact(std::intptr_t handle, void* data, std::size_t size,
                                    const Wait& wait, std::size_t& received);

/// Ends the sending direction and waits briefly for the peer to finish, so that the last
/// answer is not lost to a connection reset. Closes the socket.
void close_politely(Socket& socket, const std::atomic<bool>& cancelled) noexcept;

/// True when the text can only mean a loopback address or a name that has to be resolved to one.
[[nodiscard]] bool is_loopback_address(std::string_view address) noexcept;

}  // namespace pf::net

#endif  // PRIORITY_FABRIC_SRC_NET_HPP
