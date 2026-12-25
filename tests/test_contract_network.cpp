// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// One case for each promise of the node, the client, the wire format and the programs that was
// once broken. Everything runs on loopback with ports the operating system chooses.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "framework.hpp"
#include "multiprocess/process.hpp"
#include "priority_fabric/client.hpp"
#include "priority_fabric/durability.hpp"
#include "priority_fabric/node.hpp"
#include "priority_fabric/wire.hpp"
#include "support.hpp"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace pftest;

namespace {

#if defined(_WIN32)
using NativeSocket = SOCKET;
#else
using NativeSocket = int;
#endif

/// A frame as it came over the wire.
struct RawFrame {
    pf::Op op = pf::Op::Ping;
    std::uint64_t request_id = 0;
    std::string payload;
};

/// A connection that can say what the real client never would.
class RawPeer {
public:
    explicit RawPeer(NativeSocket handle) : handle_(handle) { open_ = true; }
    explicit RawPeer(std::uint16_t port) {
        start_sockets();
        handle_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in address = loopback(port);
        open_ = ::connect(handle_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0;
    }
    ~RawPeer() { close(); }
    RawPeer(const RawPeer&) = delete;
    RawPeer& operator=(const RawPeer&) = delete;

    /// Connects without waiting for the outcome: Windows needs two seconds to report a port that
    /// nobody listens on.
    static NativeSocket knock(std::uint16_t port) {
        start_sockets();
        const NativeSocket handle = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#if defined(_WIN32)
        u_long enable = 1;
        (void)::ioctlsocket(handle, static_cast<long>(FIONBIO), &enable);
#else
        (void)::fcntl(handle, F_SETFL, O_NONBLOCK);
#endif
        sockaddr_in address = loopback(port);
        (void)::connect(handle, reinterpret_cast<sockaddr*>(&address), sizeof(address));
        return handle;
    }

    static void start_sockets() {
#if defined(_WIN32)
        static const bool once = []() {
            WSADATA data{};
            return ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
        }();
        (void)once;
#endif
    }
    static sockaddr_in loopback(std::uint16_t port) {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        (void)::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        return address;
    }
    [[nodiscard]] bool valid() const noexcept { return open_; }

    void close() noexcept {
#if defined(_WIN32)
        (void)::closesocket(handle_);
#else
        (void)::close(handle_);
#endif
        handle_ = static_cast<NativeSocket>(-1);
    }
    /// Says that nothing more will come and keeps listening.
    void finish_sending() noexcept {
#if defined(_WIN32)
        (void)::shutdown(handle_, SD_SEND);
#else
        (void)::shutdown(handle_, SHUT_WR);
#endif
    }
    bool send(const std::string& bytes) {
        std::size_t sent = 0;
        while (sent < bytes.size()) {
#if defined(_WIN32)
            const int written = ::send(handle_, bytes.data() + sent,
                                       static_cast<int>(bytes.size() - sent), 0);
#else
            const ssize_t written =
                ::send(handle_, bytes.data() + sent, bytes.size() - sent, MSG_NOSIGNAL);
#endif
            if (written <= 0) {
                return false;
            }
            sent += static_cast<std::size_t>(written);
        }
        return true;
    }
    std::optional<std::string> read(std::size_t size) {
        std::string bytes(size, '\0');
        std::size_t received = 0;
        while (received < size) {
#if defined(_WIN32)
            const int got = ::recv(handle_, bytes.data() + received,
                                   static_cast<int>(size - received), 0);
#else
            const ssize_t got = ::recv(handle_, bytes.data() + received, size - received, 0);
#endif
            if (got <= 0) {
                return std::nullopt;
            }
            received += static_cast<std::size_t>(got);
        }
        return bytes;
    }
    std::optional<RawFrame> read_frame() {
        const auto header = read(pf::FrameHeader::kHeaderBytes);
        if (!header.has_value()) {
            return std::nullopt;
        }
        const auto number = [&header](std::size_t at, std::size_t width) {
            std::uint64_t value = 0;
            for (std::size_t i = 0; i < width; ++i) {
                value |= static_cast<std::uint64_t>(static_cast<unsigned char>((*header)[at + i]))
                         << (8 * i);
            }
            return value;
        };
        RawFrame frame;
        frame.op = static_cast<pf::Op>(number(6, 2));
        frame.request_id = number(12, 8);
        const auto rest = read(number(20, 4) + pf::FrameHeader::kTrailerBytes);
        if (!rest.has_value()) {
            return std::nullopt;
        }
        frame.payload = rest->substr(0, rest->size() - pf::FrameHeader::kTrailerBytes);
        return frame;
    }

private:
    NativeSocket handle_{};
    bool open_ = false;
};

/// Plays the node for exactly one connection.
class ScriptedNode {
public:
    explicit ScriptedNode(std::function<void(RawPeer&)> script) {
        RawPeer::start_sockets();
        listener_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in address = RawPeer::loopback(0);
        socklen_t length = sizeof(address);
        (void)::bind(listener_, reinterpret_cast<sockaddr*>(&address), sizeof(address));
        (void)::listen(listener_, 1);
        (void)::getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length);
        port_ = ntohs(address.sin_port);
        thread_ = std::thread([this, script = std::move(script)]() {
            RawPeer peer(::accept(listener_, nullptr, nullptr));
            script(peer);
        });
    }
    ~ScriptedNode() {
        thread_.join();
#if defined(_WIN32)
        (void)::closesocket(listener_);
#else
        (void)::close(listener_);
#endif
    }
    ScriptedNode(const ScriptedNode&) = delete;
    ScriptedNode& operator=(const ScriptedNode&) = delete;
    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

private:
    NativeSocket listener_{};
    std::uint16_t port_ = 0;
    std::thread thread_;
};

std::string frame_of(pf::Op op, std::uint64_t request_id, const std::string& payload) {
    pf::FrameHeader header;
    header.op = op;
    header.request_id = request_id;
    header.payload_length = static_cast<std::uint32_t>(payload.size());
    return pf::encode_frame(header, payload);
}

std::string request_of(const pf::Session& session, const std::string& inner = {}) {
    pf::Encoder encoder;
    encoder.str(pf::encode_session(pf::WireSession::from_session(session)));
    encoder.raw(inner.data(), inner.size());
    return encoder.take();
}

struct Node {
    ScratchDirectory directory{"network"};
    pf::FabricNode node;

    pf::FabricNode::Options options() const {
        pf::FabricNode::Options wanted;
        wanted.state_dir = directory.path() / "state";
        return wanted;
    }
    bool run(const pf::FabricNode::Options& wanted) {
        return node.listen(wanted).ok() && node.start().ok();
    }
};

bool say_hello(pf::NodeClient& client, std::uint16_t port, std::string_view publisher,
               std::string_view boot) {
    pf::NodeClient::Options options;
    options.port = port;
    options.io_deadline_ms = 20000;
    return client.connect(options).ok() &&
           client.hello(publisher_id(publisher), boot_for(boot)).ok();
}

bool eventually(const std::function<bool()>& condition) {
    return wait_until(condition, 400, 25);
}

struct Finished {
    int code = -1;
    std::string output;
};

/// Runs a program to its end.
Finished run_program(const char* program, const std::vector<std::string>& arguments,
                     const std::filesystem::path& log) {
    Finished finished;
    auto child = ChildProcess::spawn(program, arguments, log);
    if (child.ok()) {
        finished.code = child.value().wait();
        finished.output = child.value().output();
    }
    return finished;
}

std::string bytes_of(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    std::ostringstream bytes;
    bytes << stream.rdbuf();
    return bytes.str();
}

/// A store with a small world and one assignment, all published by pfctl itself.
bool build_with_pfctl(const std::string& state, const std::filesystem::path& log) {
    const std::vector<std::vector<std::string>> commands = {
        {"--state", state, "init"},
        {"--state", state, "class", "define", "--id", "net.gold", "--precedence", "900"},
        {"--state", state, "scope", "define", "--id", "root"},
        {"--state", state, "subject", "define", "--id", "tenant.acme"},
        {"--state", state, "assign", "--id", "a.gold", "--subject", "tenant.acme", "--scope",
         "root", "--class", "net.gold"}};
    for (const auto& command : commands) {
        if (run_program(PF_CTL_EXECUTABLE, command, log).code != 0) {
            return false;
        }
    }
    return true;
}

}  // namespace

// ---- the ceiling -------------------------------------------------------------------------

PF_TEST(contract_network, a_client_above_the_ceiling_hears_the_reason) {
    Node running;
    auto options = running.options();
    options.max_connections = 1;
    PF_REQUIRE(running.run(options));

    pf::NodeClient first;
    PF_REQUIRE(say_hello(first, running.node.port(), "wire.first", "first"));

    pf::NodeClient second;
    pf::NodeClient::Options wanted;
    wanted.port = running.node.port();
    PF_REQUIRE_OK(second.connect(wanted));
    PF_REQUIRE_FAILS(second.hello(publisher_id("wire.second"), boot_for("second")),
                     pf::StatusCode::LimitExceeded);

    // The place is free again once the first client has gone.
    first.disconnect();
    PF_CHECK(eventually([&running]() { return running.node.active_connections() == 0; }));
    pf::NodeClient third;
    PF_CHECK(say_hello(third, running.node.port(), "wire.third", "third"));
}

PF_TEST(contract_network, the_ceiling_of_the_limits_holds_too) {
    Node running;
    auto options = running.options();
    options.limits.max_connections = 1;
    PF_REQUIRE(running.run(options));
    pf::NodeClient first;
    PF_REQUIRE(say_hello(first, running.node.port(), "wire.first", "first"));
    pf::NodeClient second;
    PF_CHECK(!say_hello(second, running.node.port(), "wire.second", "second"));
    PF_CHECK_EQ(running.node.active_connections(), 1u);
}

PF_TEST(contract_network, a_node_that_may_serve_nobody_does_not_start) {
    Node running;
    auto options = running.options();
    options.max_connections = 0;
    PF_REQUIRE_FAILS(running.node.listen(options), pf::StatusCode::InvalidArgument);
    PF_CHECK(!std::filesystem::exists(options.state_dir));
}

PF_TEST(contract_network, the_last_allowed_request_is_followed_by_a_reason) {
    Node running;
    auto options = running.options();
    options.limits.max_requests_per_connection = 2;
    PF_REQUIRE(running.run(options));
    pf::NodeClient client;
    PF_REQUIRE(say_hello(client, running.node.port(), "wire.publisher", "requests"));
    PF_REQUIRE_OK(client.ping());
    PF_REQUIRE_FAILS(client.ping(), pf::StatusCode::LimitExceeded);
}

// ---- authority ---------------------------------------------------------------------------

PF_TEST(contract_network, every_request_needs_a_live_session) {
    Node running;
    PF_REQUIRE(running.run(running.options()));
    pf::NodeClient client;
    PF_REQUIRE(say_hello(client, running.node.port(), "wire.publisher", "live"));
    const pf::Session live = client.session();

    pf::Session forged = live;
    forged.token = pf::FencingToken{live.token.value + 7};
    client.set_session(forged);
    PF_REQUIRE_FAILS(client.checkpoint(), pf::StatusCode::Fenced);
    PF_REQUIRE_FAILS(client.shutdown_node(), pf::StatusCode::Fenced);

    client.set_session(live);
    PF_REQUIRE_OK(client.advance_epoch("the test moves on"));
    PF_REQUIRE_FAILS(client.ping(), pf::StatusCode::StaleEpoch);
    PF_REQUIRE_FAILS(client.stats(), pf::StatusCode::StaleEpoch);
    PF_REQUIRE_FAILS(client.integrity(), pf::StatusCode::StaleEpoch);
    pf::PriorityQuery query;
    query.subject = subject_id("tenant.acme");
    query.scope = scope_id("root");
    PF_REQUIRE_FAILS(client.evaluate(query), pf::StatusCode::StaleEpoch);

    // Asking for authority again is all it takes, on the same connection.
    PF_REQUIRE_OK(client.hello(publisher_id("wire.publisher"), boot_for("live")));
    PF_REQUIRE_OK(client.ping());
}

PF_TEST(contract_network, a_publisher_that_only_said_hello_is_fenced_when_its_socket_closes) {
    Node running;
    auto options = running.options();
    options.fence_on_disconnect = true;
    PF_REQUIRE(running.run(options));
    pf::NodeClient client;
    PF_REQUIRE(say_hello(client, running.node.port(), "wire.publisher", "hello-only"));
    const pf::FabricEpoch before = client.session().epoch;
    client.disconnect();
    PF_CHECK(eventually([&]() { return running.node.runtime()->epoch().value > before.value; }));
}

PF_TEST(contract_network, the_non_loopback_override_is_in_the_audit_log) {
    ScratchDirectory directory("network-override");
    const auto recorded = [&directory](bool override_bind) {
        pf::FabricNode node;
        pf::FabricNode::Options options;
        options.state_dir = directory.path() / "state";
        options.allow_non_loopback = override_bind;
        std::size_t entries = 0;
        const auto listened = node.listen(options);
        if (!listened.ok()) {
            note(listened.status().to_string());
        } else {
            for (const auto& entry : node.runtime()->audit(1000)) {
                if (entry.detail.find("non-loopback override") != std::string::npos) {
                    ++entries;
                }
            }
        }
        node.stop();
        return entries;
    };
    PF_CHECK_EQ(recorded(false), std::size_t{0});
    PF_CHECK_EQ(recorded(true), std::size_t{1});
    // The record is part of the history of the store and stays after the override is gone.
    PF_CHECK_EQ(recorded(false), std::size_t{1});
}

// ---- frames ------------------------------------------------------------------------------

PF_TEST(contract_network, a_frame_that_breaks_off_is_answered) {
    Node running;
    PF_REQUIRE(running.run(running.options()));
    RawPeer peer(running.node.port());
    PF_REQUIRE(peer.valid());
    const std::string frame = frame_of(pf::Op::Ping, 9, std::string(100, 'x'));
    PF_REQUIRE(peer.send(frame.substr(0, 60)));
    peer.finish_sending();
    const auto answer = peer.read_frame();
    PF_REQUIRE(answer.has_value());
    PF_CHECK(answer->op == pf::Op::Error);
    PF_CHECK_EQ(answer->request_id, std::uint64_t{9});
    const auto error = pf::decode_error_reply(answer->payload, pf::Limits{});
    PF_REQUIRE_OK(error);
    PF_CHECK(error.value().code == pf::StatusCode::Truncated);
}

PF_TEST(contract_network, the_reason_reaches_a_peer_that_was_still_sending) {
    Node running;
    PF_REQUIRE(running.run(running.options()));
    RawPeer peer(running.node.port());
    PF_REQUIRE(peer.valid());
    PF_REQUIRE(peer.send(std::string(4000, 'X')));
    // Read only after the node has finished with this connection.
    PF_REQUIRE(eventually([&running]() { return running.node.connections_accepted() == 1 &&
                                                running.node.active_connections() == 0; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const auto answer = peer.read_frame();
    PF_REQUIRE(answer.has_value());
    PF_CHECK(answer->op == pf::Op::Error);
}

PF_TEST(contract_network, bytes_behind_a_request_without_payload_are_refused) {
    Node running;
    PF_REQUIRE(running.run(running.options()));
    pf::NodeClient client;
    PF_REQUIRE(say_hello(client, running.node.port(), "wire.publisher", "trailing"));
    RawPeer peer(running.node.port());
    PF_REQUIRE(peer.valid());
    for (const pf::Op op : {pf::Op::Ping, pf::Op::Stats, pf::Op::Checkpoint, pf::Op::Integrity,
                            pf::Op::Audit, pf::Op::Shutdown}) {
        PF_REQUIRE(peer.send(frame_of(op, 1, request_of(client.session(), "extra"))));
        const auto answer = peer.read_frame();
        PF_REQUIRE(answer.has_value());
        PF_CHECK(answer->op == pf::Op::Error);
    }
    PF_REQUIRE_OK(client.ping());
}

PF_TEST(contract_network, an_audit_answer_fits_into_one_frame) {
    Node running;
    auto options = running.options();
    options.limits.max_frame_payload = 2048;
    PF_REQUIRE(running.run(options));
    pf::NodeClient client;
    PF_REQUIRE(say_hello(client, running.node.port(), "wire.publisher", "audit"));
    for (std::uint32_t i = 0; i < 40; ++i) {
        PF_REQUIRE_OK(client.define_class(make_class("net.c" + std::to_string(i), 100 + i)));
    }
    const auto all = running.node.runtime()->audit(1000);
    RawPeer peer(running.node.port());
    PF_REQUIRE(peer.valid());
    PF_REQUIRE(peer.send(frame_of(pf::Op::Audit, 1, request_of(client.session()))));
    const auto answer = peer.read_frame();
    PF_REQUIRE(answer.has_value());
    PF_CHECK(answer->op == pf::Op::Response);
    PF_CHECK(answer->payload.size() <= options.limits.max_frame_payload);
    // The newest entry is the last one.
    PF_CHECK(answer->payload.find(pf::encode_audit_entry(all.back())) != std::string::npos);
    PF_CHECK(answer->payload.find(pf::encode_audit_entry(all.front())) == std::string::npos);
}

PF_TEST(contract_network, an_error_that_says_ok_is_not_a_reply) {
    PF_CHECK(!pf::decode_error_reply(pf::encode_error_reply(pf::StatusCode::Ok, "fine"),
                                     pf::Limits{})
                  .ok());
}

PF_TEST(contract_network, a_handshake_reply_without_authority_is_refused) {
    pf::HelloResponse response;
    response.node_id = publisher_id("pf.node.1");
    response.node_boot = boot_for("node");
    response.epoch = pf::FabricEpoch{3};
    response.token = pf::FencingToken{4};
    PF_CHECK(pf::decode_hello_response(pf::encode_hello_response(response), pf::Limits{}).ok());
    response.token = pf::FencingToken::none();
    PF_CHECK(!pf::decode_hello_response(pf::encode_hello_response(response), pf::Limits{}).ok());
    response.token = pf::FencingToken{4};
    response.epoch = pf::FabricEpoch::unestablished();
    PF_CHECK(!pf::decode_hello_response(pf::encode_hello_response(response), pf::Limits{}).ok());
}

// ---- the client --------------------------------------------------------------------------

PF_TEST(contract_network, a_connection_is_not_used_after_a_missing_reply) {
    std::atomic<bool> done{false};
    ScriptedNode scripted([&done](RawPeer& peer) {
        (void)peer.read_frame();
        while (!done.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    });
    pf::NodeClient client;
    pf::NodeClient::Options options;
    options.port = scripted.port();
    options.io_deadline_ms = 200;
    const bool connected = client.connect(options).ok();
    const bool answered =
        client.hello(publisher_id("wire.publisher"), boot_for("silent")).ok();
    const bool still_connected = client.connected();
    done.store(true);
    PF_CHECK(connected);
    PF_CHECK(!answered);
    PF_CHECK(!still_connected);
}

PF_TEST(contract_network, a_reply_that_trickles_in_does_not_hold_the_client_for_ever) {
    ScriptedNode scripted([](RawPeer& peer) {
        (void)peer.read_frame();
        // The header promises a megabyte; one byte at a time follows for as long as the client
        // listens.
        const std::string frame =
            frame_of(pf::Op::Response, 1, std::string(std::size_t{1} << 20, 'x'));
        if (!peer.send(frame.substr(0, pf::FrameHeader::kHeaderBytes))) {
            return;
        }
        while (peer.send("x")) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    });
    pf::NodeClient client;
    pf::NodeClient::Options options;
    options.port = scripted.port();
    options.io_deadline_ms = 500;
    const bool connected = client.connect(options).ok();
    const bool answered =
        client.hello(publisher_id("wire.publisher"), boot_for("trickle")).ok();
    client.disconnect();
    PF_CHECK(connected);
    PF_CHECK(!answered);
}

PF_TEST(contract_network, a_request_above_the_frame_bound_is_not_sent) {
    Node running;
    PF_REQUIRE(running.run(running.options()));
    pf::NodeClient client;
    pf::NodeClient::Options options;
    options.port = running.node.port();
    options.limits.max_frame_payload = 160;
    PF_REQUIRE_OK(client.connect(options));
    PF_REQUIRE_OK(client.hello(publisher_id("wire.publisher"), boot_for("bound")));
    auto definition = make_class("net.gold", 900);
    definition.description = std::string(400, 'd');
    PF_REQUIRE_FAILS(client.define_class(definition), pf::StatusCode::LimitExceeded);
    PF_REQUIRE_OK(client.ping());
}

// ---- starting and stopping ----------------------------------------------------------------

PF_TEST(contract_network, a_stopped_node_can_listen_again) {
    Node running;
    PF_REQUIRE(running.run(running.options()));
    running.node.stop();
    PF_REQUIRE(running.run(running.options()));
    pf::NodeClient client;
    pf::NodeClient::Options options;
    options.port = running.node.port();
    options.io_deadline_ms = 5000;
    PF_REQUIRE_OK(client.connect(options));
    PF_REQUIRE_OK(client.hello(publisher_id("wire.publisher"), boot_for("again")));
}

PF_TEST(contract_network, a_failed_start_leaves_the_store_free) {
    Node running;
    auto options = running.options();
    options.ready_file = running.directory.path() / "missing" / "folder" / "ready.txt";
    PF_CHECK(!running.node.listen(options).ok());
    pf::FabricRuntime::Options store;
    store.state_dir = options.state_dir;
    PF_REQUIRE_OK(pf::FabricRuntime::open(store));
}

PF_TEST(contract_network, a_running_node_can_be_moved) {
    ScratchDirectory directory("network-moved");
    pf::FabricNode first;
    pf::FabricNode::Options options;
    options.state_dir = directory.path() / "state";
    PF_REQUIRE_OK(first.listen(options));
    PF_REQUIRE_OK(first.start());
    pf::FabricNode second = std::move(first);
    pf::NodeClient client;
    PF_CHECK(say_hello(client, second.port(), "wire.publisher", "moved"));
}

PF_TEST(contract_network, stopping_does_not_wait_for_a_peer_that_never_reads) {
    Node running;
    PF_REQUIRE(running.run(running.options()));
    pf::NodeClient client;
    PF_REQUIRE(say_hello(client, running.node.port(), "wire.publisher", "deaf"));
    for (std::uint32_t i = 0; i < 200; ++i) {
        PF_REQUIRE_OK(running.node.runtime()->define_class(
            client.session(), make_class("net.c" + std::to_string(i), 100 + i)));
    }
    RawPeer peer(running.node.port());
    PF_REQUIRE(peer.valid());
    const std::string request = frame_of(pf::Op::Audit, 1, request_of(client.session()));
    // Far more answers than the buffers between two sockets hold.
    for (int i = 0; i < 400; ++i) {
        PF_REQUIRE(peer.send(request));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    running.node.stop();
    PF_CHECK_EQ(running.node.active_connections(), 0u);
}

PF_TEST(contract_network, stopping_while_clients_arrive_ends) {
    for (int round = 0; round < 40; ++round) {
        Node running;
        auto options = running.options();
        options.fsync_records = false;
        PF_REQUIRE(running.run(options));
        const std::uint16_t port = running.node.port();
        std::atomic<int> under_way{0};
        // The clients say nothing and stay: only the node itself can end their connections.
        std::vector<std::vector<std::unique_ptr<RawPeer>>> peers(2);
        std::vector<std::thread> clients;
        for (auto& mine : peers) {
            clients.emplace_back([port, &under_way, &mine]() {
                for (int n = 0; n < 10; ++n) {
                    mine.push_back(std::make_unique<RawPeer>(RawPeer::knock(port)));
                    ++under_way;
                }
            });
        }
        while (under_way.load() < 4) {
            std::this_thread::yield();
        }
        running.node.stop();
        for (auto& client : clients) {
            client.join();
        }
        PF_CHECK_EQ(running.node.active_connections(), 0u);
    }
}

// ---- pf_node and pf_probe ------------------------------------------------------------------

PF_TEST(contract_network, pf_node_refuses_options_it_cannot_mean) {
    ScratchDirectory directory("network-options");
    const std::filesystem::path state = directory.path() / "state";
    const std::vector<std::vector<std::string>> wrong = {
        {"--port", "70000", "--run-for-ms", "50"},
        {"--port", "-1", "--run-for-ms", "50"},
        {"--max-connections", "0", "--run-for-ms", "50"},
        {"--max-connections", "4x", "--run-for-ms", "50"},
        {"--idle-timeout-ms", "5s", "--run-for-ms", "50"},
        {"--run-for-ms", "50ms"},
        {"--quiet", "--quiet", "--run-for-ms", "50"},
    };
    int index = 0;
    for (const auto& options : wrong) {
        std::vector<std::string> arguments{"--state", state.string()};
        arguments.insert(arguments.end(), options.begin(), options.end());
        const auto run = run_program(PF_NODE_EXECUTABLE, arguments,
                                     directory.path() / (std::to_string(++index) + ".log"));
        PF_CHECK_EQ(run.code, 2);
    }
    PF_CHECK(!std::filesystem::exists(state));
}

PF_TEST(contract_network, pf_node_ends_after_a_shutdown_request_before_its_time) {
    ScratchDirectory directory("network-timer");
    const std::filesystem::path ready = directory.path() / "ready.txt";
    auto child = ChildProcess::spawn(
        PF_NODE_EXECUTABLE,
        {"--state", (directory.path() / "state").string(), "--ready-file", ready.string(),
         "--run-for-ms", "600000"},
        directory.path() / "node.log");
    PF_REQUIRE_OK(child);
    std::string port;
    PF_REQUIRE(wait_until(
        [&]() {
            port = find_value(read_lines(ready), "port");
            return !port.empty();
        },
        2400, 25));
    pf::NodeClient client;
    PF_REQUIRE(say_hello(client, static_cast<std::uint16_t>(std::stoul(port)), "wire.publisher",
                         "timer"));
    PF_REQUIRE_OK(client.shutdown_node());
    PF_REQUIRE(wait_until([&child]() { return !child.value().running(); }, 800, 25));
    PF_CHECK_EQ(child.value().wait(), 0);
}

PF_TEST(contract_network, pf_probe_only_asks_and_knows_its_modes) {
    Node running;
    PF_REQUIRE(running.run(running.options()));
    const std::string port = std::to_string(running.node.port());
    const auto log = running.directory.path() / "probe.log";
    PF_CHECK_EQ(run_program(PF_PROBE_EXECUTABLE, {"--port", port, "--mode", "qery"}, log).code, 2);
    const auto asked = run_program(PF_PROBE_EXECUTABLE, {"--port", port, "--mode", "query"}, log);
    PF_CHECK_EQ(asked.code, 0);
    PF_CHECK(asked.output.find("outcome=REJECTED") != std::string::npos);
    PF_CHECK_EQ(running.node.runtime()->state_stats().classes, std::uint64_t{0});
}

// ---- pfctl -------------------------------------------------------------------------------

PF_TEST(contract_network, pfctl_leaves_the_store_of_a_live_node_alone) {
    Node running;
    PF_REQUIRE(running.run(running.options()));
    pf::NodeClient client;
    PF_REQUIRE(say_hello(client, running.node.port(), "wire.publisher", "beside"));
    PF_REQUIRE_OK(client.define_class(make_class("net.gold", 900)));
    const std::string state = running.options().state_dir.string();
    const auto journal = running.options().state_dir / pf::DurableLayout::journal_segment_name(0);
    const auto log = running.directory.path() / "pfctl.log";

    const std::string before = bytes_of(journal);
    PF_CHECK(!before.empty());
    const auto listed =
        run_program(PF_CTL_EXECUTABLE, {"--state", state, "--shared", "class", "list"}, log);
    PF_CHECK_EQ(listed.code, 0);
    PF_CHECK(listed.output.find("net.gold") != std::string::npos);
    PF_CHECK_EQ(run_program(PF_CTL_EXECUTABLE,
                            {"--state", state, "--shared", "query", "--subject", "tenant.acme",
                             "--scope", "root"},
                            log)
                    .code,
                3);
    PF_CHECK(run_program(PF_CTL_EXECUTABLE,
                         {"--state", state, "--shared", "class", "define", "--id", "net.silver",
                          "--precedence", "500"},
                         log)
                 .code != 0);
    PF_CHECK(bytes_of(journal) == before);

    // Without --shared the live node keeps the directory, and pfctl says so.
    const auto refused = run_program(PF_CTL_EXECUTABLE, {"--state", state, "stats"}, log);
    PF_CHECK_EQ(refused.code, 1);
    PF_CHECK(refused.output.find("already") != std::string::npos);

    // What the node wrote afterwards still continues its own history.
    PF_REQUIRE_OK(client.define_class(make_class("net.bronze", 100)));
    running.node.stop();
    PF_CHECK_EQ(run_program(PF_CTL_EXECUTABLE, {"--state", state, "verify"}, log).code, 0);
}

PF_TEST(contract_network, a_command_that_reads_changes_nothing) {
    ScratchDirectory directory("network-reads");
    const auto log = directory.path() / "pfctl.log";
    const std::string absent = (directory.path() / "absent").string();
    PF_CHECK_EQ(run_program(PF_CTL_EXECUTABLE, {"--state", absent, "verify"}, log).code, 1);
    PF_CHECK(!std::filesystem::exists(absent));

    const std::string state = (directory.path() / "state").string();
    PF_REQUIRE(build_with_pfctl(state, log));
    const auto journal = directory.path() / "state" / pf::DurableLayout::journal_segment_name(0);
    const std::string before = bytes_of(journal);
    for (const std::string command : {"verify", "stats", "audit"}) {
        PF_CHECK_EQ(run_program(PF_CTL_EXECUTABLE, {"--state", state, command}, log).code, 0);
    }
    PF_CHECK_EQ(run_program(PF_CTL_EXECUTABLE, {"--state", state, "subject", "list"}, log).code, 0);
    PF_CHECK(bytes_of(journal) == before);
}

PF_TEST(contract_network, pfctl_refuses_a_wrong_command_line_before_it_opens_the_store) {
    ScratchDirectory directory("network-commands");
    const auto log = directory.path() / "pfctl.log";
    const std::string state = (directory.path() / "state").string();
    const std::vector<std::vector<std::string>> wrong = {
        {"clas", "list"},
        {"class", "lst"},
        {"class", "define", "--id", "net.gold", "--precedence", "4294967396"},
        {"class", "define", "--id", "net.gold", "--precedence", "5", "--parent", "net.base"},
        {"class", "define", "--id", "net.gold", "--id", "net.silver", "--precedence", "5"},
        {"audit", "--limit", "ten"},
        {"query", "--subject", "s", "--scope", "r", "--as-of-epoch", "1x"},
        {"stats", "now"},
    };
    for (const auto& command : wrong) {
        std::vector<std::string> arguments{"--state", state};
        arguments.insert(arguments.end(), command.begin(), command.end());
        PF_CHECK_EQ(run_program(PF_CTL_EXECUTABLE, arguments, log).code, 2);
    }
    PF_CHECK(!std::filesystem::exists(state));
}

PF_TEST(contract_network, pfctl_keeps_every_parent_of_a_subject) {
    ScratchDirectory directory("network-parents");
    const auto log = directory.path() / "pfctl.log";
    const std::string state = (directory.path() / "state").string();
    for (const std::string id : {"base.one", "base.two"}) {
        PF_REQUIRE(run_program(PF_CTL_EXECUTABLE,
                               {"--state", state, "subject", "define", "--id", id}, log)
                       .code == 0);
    }
    PF_REQUIRE(run_program(PF_CTL_EXECUTABLE,
                           {"--state", state, "subject", "define", "--id", "tenant.acme",
                            "--parent", "base.one", "--parent", "base.two"},
                           log)
                   .code == 0);
    const auto listed =
        run_program(PF_CTL_EXECUTABLE, {"--state", state, "subject", "list"}, log);
    PF_CHECK(listed.output.find("inherits=base.one,base.two") != std::string::npos);
}

PF_TEST(contract_network, pfctl_finds_its_own_evidence_however_the_directory_is_written) {
    ScratchDirectory directory("network-spelling");
    const auto log = directory.path() / "pfctl.log";
    const std::string state = (directory.path() / "state").string();
    PF_REQUIRE(build_with_pfctl(state, log));
    for (const std::string& spelled : {state, state + "/"}) {
        const auto asked = run_program(PF_CTL_EXECUTABLE,
                                       {"--state", spelled, "query", "--subject", "tenant.acme",
                                        "--scope", "root", "--json"},
                                       log);
        PF_CHECK_EQ(asked.code, 0);
        PF_CHECK(asked.output.find("ASSIGNED") != std::string::npos);
    }
}

PF_TEST(contract_network, pfctl_can_inspect_a_damaged_store) {
    ScratchDirectory directory("network-damaged");
    const auto log = directory.path() / "pfctl.log";
    const std::string state = (directory.path() / "state").string();
    PF_REQUIRE(build_with_pfctl(state, log));
    const auto journal = directory.path() / "state" / pf::DurableLayout::journal_segment_name(0);
    {
        std::fstream stream(journal, std::ios::in | std::ios::out | std::ios::binary);
        stream.seekp(60);
        stream.write("\xFF\xFF\xFF\xFF", 4);
        PF_REQUIRE(stream.good());
    }
    const auto verified = run_program(PF_CTL_EXECUTABLE, {"--state", state, "verify"}, log);
    PF_CHECK_EQ(verified.code, 4);
    PF_CHECK(verified.output.find("ok=false") != std::string::npos);
}
