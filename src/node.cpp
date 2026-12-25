// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include "priority_fabric/node.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "fsutil.hpp"
#include "net.hpp"
#include "priority_fabric/digest.hpp"
#include "priority_fabric/text.hpp"
#include "priority_fabric/wire.hpp"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace pf {
namespace {

std::uint64_t current_process_id() {
#if defined(_WIN32)
    return static_cast<std::uint64_t>(::GetCurrentProcessId());
#else
    return static_cast<std::uint64_t>(::getpid());
#endif
}

/// Decodes a request that carries an authority block followed by an op payload.
struct SessionRequest {
    WireSession session;
    std::string inner;
};

Result<SessionRequest> decode_session_request(const std::string& payload, const Limits& limits) {
    Decoder decoder(payload.data(), payload.size(), limits);
    auto session_blob = decoder.str(limits.max_record_payload);
    if (!session_blob.ok()) {
        return session_blob.status();
    }
    Decoder session_decoder(session_blob.value().data(), session_blob.value().size(), limits);
    auto session = decode_session(session_decoder);
    if (!session.ok()) {
        return session.status();
    }
    auto session_end = session_decoder.finish();
    if (!session_end.ok()) {
        return session_end.status();
    }
    auto inner = decoder.raw(decoder.remaining());
    if (!inner.ok()) {
        return inner.status();
    }
    SessionRequest request;
    request.session = std::move(session.value());
    request.inner = std::move(inner.value());
    return request;
}

}  // namespace

/// The node's working parts. Threads hold this object and never the FabricNode around it,
/// which may be moved while they run.
struct FabricNode::Impl {
    Options options;
    std::unique_ptr<FabricRuntime> runtime;
    net::Listener listener;
    PublisherId node_id;
    BootId node_boot;
    std::uint32_t max_connections = 0;

    std::atomic<bool> stopping{false};
    std::atomic<bool> listening{false};
    std::atomic<std::uint64_t> connections_accepted{0};
    std::atomic<std::uint32_t> active_connections{0};
    /// Connections above the ceiling that are still to be told so.
    std::atomic<std::uint32_t> waiting_refusals{0};

    /// Guards the worker bookkeeping only. It is never held while joining a thread: stop()
    /// takes what it needs, releases the lock and joins outside it.
    mutable std::mutex bookkeeping;
    /// Signals the end of the accept loop, which can run on a thread of the caller.
    std::condition_variable accept_ended;
    bool accepting = false;
    /// Serializes stop() so that a second caller waits for the first to finish draining
    /// instead of racing it into the runtime teardown.
    std::mutex stop_mutex;
    /// A connection thread sets its flag as its last act; finished threads are joined and
    /// dropped at the next accept instead of being kept until stop().
    struct Worker {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> exited;
    };
    std::vector<Worker> workers;
    std::thread serve_thread;
    bool owns_serve_thread = false;

    [[nodiscard]] VoidResult open(const Options& requested);
    [[nodiscard]] VoidResult accept_loop();
    /// Takes one of the places a served connection needs.
    [[nodiscard]] bool admit() noexcept;
    void run_connection(net::Socket socket, bool admitted);
    /// Serves one connection until the peer leaves, the node stops, or a bound trips.
    void serve_connection(net::Socket& socket, bool& admitted);
    [[nodiscard]] VoidResult send_error(std::intptr_t socket_handle, std::uint64_t request_id,
                                        StatusCode code, std::string_view message) const;
    [[nodiscard]] Result<std::string> dispatch(const FrameHeader& frame, const std::string& payload,
                                               std::vector<Session>& publishers);
    void stop();
};

namespace {

/// How long a client above the ceiling may take to say hello before it is refused anyway.
constexpr std::uint32_t kRefusalWaitMs = 5000;
constexpr std::uint32_t kRefusalSliceMs = 100;
constexpr std::uint32_t kMaxWaitingRefusals = 32;

/// Remembers which publishers spoke on a connection, the newest session of each.
void remember(std::vector<Session>& publishers, const Session& session) {
    for (auto& known : publishers) {
        if (known.publisher == session.publisher && known.boot == session.boot) {
            known = session;
            return;
        }
    }
    publishers.push_back(session);
}

/// Operations whose request is the session block and nothing else.
bool carries_no_payload(Op op) noexcept {
    return op == Op::Stats || op == Op::Checkpoint || op == Op::Audit || op == Op::Integrity ||
           op == Op::Ping || op == Op::Shutdown;
}

bool is_request(Op op) noexcept {
    switch (op) {
        case Op::Hello:
        case Op::DefineClass:
        case Op::DefineScope:
        case Op::DefinePolicy:
        case Op::DefineSubject:
        case Op::Assign:
        case Op::Retire:
        case Op::Query:
        case Op::AdvanceEpoch:
        case Op::Fence:
        case Op::Stats:
        case Op::Checkpoint:
        case Op::Audit:
        case Op::Integrity:
        case Op::Ping:
        case Op::Shutdown: return true;
        case Op::HelloAck:
        case Op::Response:
        case Op::Error: break;
    }
    return false;
}

}  // namespace

FabricNode::FabricNode() : impl_(std::make_unique<Impl>()) {}

FabricNode::~FabricNode() {
    if (impl_) {
        stop();
    }
}

FabricNode::FabricNode(FabricNode&&) noexcept = default;

FabricNode& FabricNode::operator=(FabricNode&& other) noexcept {
    if (this != &other) {
        stop();
        impl_ = std::move(other.impl_);
    }
    return *this;
}

VoidResult FabricNode::listen(const Options& options) {
    if (!impl_) {
        return make_error(StatusCode::NotReady, "the node was never constructed");
    }
    Impl& impl = *impl_;
    std::lock_guard<std::mutex> stop_guard(impl.stop_mutex);
    if (impl.listening) {
        return make_error(StatusCode::AlreadyExists, "the node is already listening");
    }
    auto opened = impl.open(options);
    if (!opened.ok()) {
        impl.listener.close();
        impl.runtime.reset();
        return opened;
    }
    impl.connections_accepted = 0;
    impl.stopping = false;
    impl.listening = true;
    return VoidResult{};
}

VoidResult FabricNode::Impl::open(const Options& requested) {
    options = requested;
    max_connections = std::min(requested.max_connections, requested.limits.max_connections);
    if (max_connections == 0) {
        return make_error(StatusCode::InvalidArgument,
                          "a node that may serve no connection at all is of no use");
    }

    auto boot = BootId::generate();
    if (!boot.ok()) {
        return boot.status();
    }
    node_boot = boot.value();

    // Not string(): it throws for a path the code page of the system cannot express.
    const auto state_text = requested.state_dir.u8string();
    const std::uint64_t tag =
        fnv1a64(std::string(state_text.begin(), state_text.end()));
    const std::string node_id_text = "pf.node." + std::to_string(tag);
    auto parsed_id = PublisherId::parse(node_id_text, requested.limits);
    if (!parsed_id.ok()) {
        return parsed_id.status();
    }
    node_id = parsed_id.value();

    auto bound = net::listen_on(requested.bind_address, requested.port, max_connections,
                                requested.allow_non_loopback);
    if (!bound.ok()) {
        return bound.status();
    }
    listener = std::move(bound.value());

    FabricRuntime::Options runtime_options;
    runtime_options.state_dir = requested.state_dir;
    runtime_options.limits = requested.limits;
    runtime_options.create_if_missing = requested.create_if_missing;
    runtime_options.fsync_records = requested.fsync_records;
    runtime_options.instance_boot_id = node_boot;
    // A node is the authority for its state directory: taking it over is a new incarnation, so
    // the epoch moves and everything from before the restart stops being usable.
    runtime_options.advance_epoch_on_open = requested.advance_epoch_on_open;
    auto opened = FabricRuntime::open(runtime_options);
    if (!opened.ok()) {
        return opened.status();
    }
    runtime = std::make_unique<FabricRuntime>(std::move(opened.value()));

    if (requested.allow_non_loopback) {
        // Durable before the first connection is served. The incarnation is the same at every
        // start, so that restarts do not use up the incarnations a publisher may have.
        auto recorded = runtime->grant_authority(
            node_id, BootId::from_seed("pf.node/non-loopback-override/" + node_id.str()),
            "non-loopback override in force, listening on " + listener.address() + ":" +
                std::to_string(listener.port()));
        if (!recorded.ok()) {
            return make_error(recorded.status().code(),
                              "the non-loopback override cannot be recorded in the audit log: " +
                                  recorded.status().message());
        }
    }

    if (!requested.ready_file.empty()) {
        std::string contents;
        contents.append("port=").append(std::to_string(listener.port())).append("\n");
        contents.append("address=").append(listener.address()).append("\n");
        contents.append("node_id=").append(node_id.str()).append("\n");
        contents.append("node_boot=").append(node_boot.hex()).append("\n");
        contents.append("pid=").append(std::to_string(current_process_id())).append("\n");
        auto written = fsutil::write_atomic(requested.ready_file, contents, true);
        if (!written.ok()) {
            return written.status();
        }
    }
    return VoidResult{};
}

VoidResult FabricNode::serve() {
    if (!impl_) {
        return make_error(StatusCode::NotReady, "the node was never constructed");
    }
    return impl_->accept_loop();
}

bool FabricNode::Impl::admit() noexcept {
    std::uint32_t current = active_connections.load();
    while (current < max_connections) {
        if (active_connections.compare_exchange_weak(current, current + 1)) {
            ++connections_accepted;
            return true;
        }
    }
    return false;
}

VoidResult FabricNode::Impl::accept_loop() {
    {
        std::lock_guard<std::mutex> guard(bookkeeping);
        if (!listening) {
            return make_error(StatusCode::NotReady, "the node is not listening");
        }
        if (accepting) {
            return make_error(StatusCode::AlreadyExists, "the node is already serving");
        }
        accepting = true;
    }

    VoidResult outcome;
    while (!stopping.load()) {
        auto accepted = listener.accept_one(stopping);
        if (!accepted.ok()) {
            if (!stopping.load()) {
                outcome = make_error(StatusCode::TransportError, "the accept loop stopped: " +
                                                                     accepted.status().message());
            }
            break;
        }
        net::Socket socket = std::move(accepted.value());

        std::vector<std::thread> finished;
        {
            std::lock_guard<std::mutex> guard(bookkeeping);
            for (auto it = workers.begin(); it != workers.end();) {
                if (it->exited->load()) {
                    finished.push_back(std::move(it->thread));
                    it = workers.erase(it);
                } else {
                    ++it;
                }
            }
        }
        // Joined outside the bookkeeping lock, like stop() does; these threads have already
        // finished their work.
        for (auto& thread : finished) {
            thread.join();
        }

        const bool admitted = admit();
        if (!admitted && waiting_refusals.load() >= kMaxWaitingRefusals) {
            // Too many to wait for: the reason goes out at once, for whoever still reads it.
            (void)send_error(socket.handle(), 0, StatusCode::LimitExceeded,
                             "the node is already serving its maximum of " +
                                 std::to_string(max_connections) + " connections");
            continue;
        }
        if (!admitted) {
            ++waiting_refusals;
        }
        try {
            auto exited = std::make_shared<std::atomic<bool>>(false);
            auto owned = std::make_shared<net::Socket>(std::move(socket));
            std::lock_guard<std::mutex> guard(bookkeeping);
            workers.reserve(workers.size() + 1);
            std::thread worker([this, owned, admitted, exited]() {
                run_connection(std::move(*owned), admitted);
                exited->store(true);
            });
            workers.push_back(Worker{std::move(worker), exited});
        } catch (const std::exception&) {
            // No memory or no thread for this one: the connection ends, the node goes on.
            --(admitted ? active_connections : waiting_refusals);
        }
    }

    listener.close();
    {
        std::lock_guard<std::mutex> guard(bookkeeping);
        accepting = false;
        // Under the lock: once it is released, stop() may let this object go.
        accept_ended.notify_all();
    }
    return outcome;
}

void FabricNode::Impl::run_connection(net::Socket socket, bool admitted) {
    const bool waited = !admitted;
    try {
        serve_connection(socket, admitted);
    } catch (const std::exception&) {
        // One connection never ends the node.
        (void)0;
    }
    // The place is free before the peer can notice the end, so that it may come back at once.
    if (admitted) {
        --active_connections;
    }
    net::close_politely(socket, stopping);
    if (waited) {
        --waiting_refusals;
    }
}

void FabricNode::Impl::serve_connection(net::Socket& socket, bool& admitted) {
    const net::Wait wait{options.idle_timeout_ms, &stopping};

    // Above the ceiling: the client hears why once it has said something, because only then is
    // it listening. A place that becomes free in the meantime is taken.
    for (std::uint32_t waited = 0; !admitted && waited < kRefusalWaitMs;
         waited += kRefusalSliceMs) {
        const bool spoke =
            net::wait_readable(socket.handle(), net::Wait{kRefusalSliceMs, &stopping}).ok();
        admitted = admit();
        if (spoke || stopping.load()) {
            break;
        }
    }

    std::uint64_t served = 0;
    std::vector<Session> publishers;
    while (!stopping.load()) {
        std::string header_bytes(FrameHeader::kHeaderBytes, '\0');
        std::size_t received = 0;
        auto header_status =
            net::recv_exact(socket.handle(), header_bytes.data(), header_bytes.size(),
                            admitted ? wait : net::Wait{kRefusalSliceMs, &stopping}, received);
        const auto* header = reinterpret_cast<const std::uint8_t*>(header_bytes.data());
        auto read_le = [](const std::uint8_t* data, std::size_t width) {
            std::uint64_t value = 0;
            for (std::size_t i = 0; i < width; ++i) {
                value |= static_cast<std::uint64_t>(data[i]) << (8 * i);
            }
            return value;
        };
        if (!admitted) {
            const bool complete =
                header_status.ok() && read_le(header, 4) == FrameHeader::kMagic;
            (void)send_error(socket.handle(), complete ? read_le(header + 12, 8) : 0,
                             StatusCode::LimitExceeded,
                             "the node is already serving its maximum of " +
                                 std::to_string(max_connections) + " connections");
            break;
        }
        if (!header_status.ok()) {
            if (received > 0 && !stopping.load()) {
                (void)send_error(socket.handle(), 0, StatusCode::Truncated,
                                 "the connection ended inside a frame header");
            }
            break;
        }
        if (read_le(header, 4) != FrameHeader::kMagic) {
            (void)send_error(socket.handle(), 0, StatusCode::ProtocolError,
                             "the frame does not start with the fabric magic value");
            break;
        }

        FrameHeader frame;
        frame.format = static_cast<std::uint16_t>(read_le(header + 4, 2));
        frame.op = static_cast<Op>(read_le(header + 6, 2));
        frame.flags = static_cast<std::uint32_t>(read_le(header + 8, 4));
        frame.request_id = read_le(header + 12, 8);
        frame.payload_length = static_cast<std::uint32_t>(read_le(header + 20, 4));

        auto header_ok = validate_frame_header(frame, options.limits);
        if (!header_ok.ok()) {
            (void)send_error(socket.handle(), frame.request_id, header_ok.status().code(),
                             header_ok.status().message());
            break;
        }

        std::string body(static_cast<std::size_t>(frame.payload_length) +
                             FrameHeader::kTrailerBytes,
                         '\0');
        auto body_status =
            net::recv_exact(socket.handle(), body.data(), body.size(), wait, received);
        if (!body_status.ok()) {
            if (!stopping.load()) {
                (void)send_error(socket.handle(), frame.request_id, StatusCode::Truncated,
                                 "the connection ended inside a frame");
            }
            break;
        }

        std::string frame_buffer = header_bytes + body;
        auto checksum = verify_frame_checksum(frame_buffer, frame);
        if (!checksum.ok()) {
            (void)send_error(socket.handle(), frame.request_id, checksum.status().code(),
                             checksum.status().message());
            break;
        }
        if (++served > options.limits.max_requests_per_connection) {
            (void)send_error(socket.handle(), frame.request_id, StatusCode::LimitExceeded,
                             "this connection has sent its maximum of " +
                                 std::to_string(options.limits.max_requests_per_connection) +
                                 " requests");
            break;
        }
        const std::string payload =
            frame_buffer.substr(FrameHeader::kHeaderBytes, frame.payload_length);

        auto reply = dispatch(frame, payload, publishers);
        if (reply.ok() && reply.value().size() > options.limits.max_frame_payload) {
            reply = make_error(StatusCode::LimitExceeded,
                               "the answer takes " + std::to_string(reply.value().size()) +
                                   " bytes, a frame may carry " +
                                   std::to_string(options.limits.max_frame_payload));
        }
        if (!reply.ok()) {
            auto told = send_error(socket.handle(), frame.request_id, reply.status().code(),
                                   reply.status().message());
            if (frame.op == Op::Hello || !told.ok()) {
                break;  // a peer that cannot handshake gets no further service
            }
            continue;
        }
        const std::string response = reply.value();
        const std::string out = encode_frame(
            FrameHeader{PRIORITY_FABRIC_FORMAT_VERSION, Op::Response, 0, frame.request_id,
                        static_cast<std::uint32_t>(response.size())},
            response);
        auto sent = net::send_all(socket.handle(), out.data(), out.size(), wait);
        if (frame.op == Op::Shutdown) {
            stopping.store(true);  // not before the peer has its answer
        }
        if (!sent.ok()) {
            break;
        }
    }

    // A publisher that lost its socket is treated as gone. Nothing is inferred about the
    // process itself: the fabric advances the epoch, which is a durable, explainable act. One
    // advance covers everybody, so the first session that still may ask for it is enough.
    if (options.fence_on_disconnect && !stopping.load()) {
        for (auto it = publishers.rbegin(); it != publishers.rend(); ++it) {
            if (runtime->advance_epoch(*it, "publisher socket closed").ok()) {
                break;
            }
        }
    }
}

Result<std::string> FabricNode::Impl::dispatch(const FrameHeader& frame,
                                               const std::string& payload,
                                               std::vector<Session>& publishers) {
    const Limits& limits = options.limits;

    if (!is_request(frame.op)) {
        return make_error(StatusCode::ProtocolError,
                          "operation '" + std::string(to_string(frame.op)) +
                              "' is not valid in this position");
    }

    if (frame.op == Op::Hello) {
        auto request = decode_hello(payload, limits);
        if (!request.ok()) {
            return request.status();
        }
        auto session = runtime->grant_authority(request.value().publisher,
                                                     request.value().boot);
        if (!session.ok()) {
            return session.status();
        }
        remember(publishers, session.value());
        HelloResponse response;
        response.node_id = node_id;
        response.node_boot = node_boot;
        response.epoch = session.value().epoch;
        response.token = session.value().token;
        response.state_generation = runtime->state_generation();
        response.node_pid = current_process_id();
        return encode_hello_response(response);
    }

    auto request = decode_session_request(payload, limits);
    if (!request.ok()) {
        return request.status();
    }
    const Session session = request.value().session.to_session();
    const std::string& inner = request.value().inner;
    if (carries_no_payload(frame.op) && !inner.empty()) {
        return make_error(StatusCode::ProtocolError,
                          "operation '" + std::string(to_string(frame.op)) + "' takes no payload, " +
                              std::to_string(inner.size()) + " unexpected byte(s)");
    }
    // Every request, also one that only reads: a cached session cannot outlive a fence, an
    // epoch advance or a takeover.
    auto authorized = runtime->check_session(session);
    if (!authorized.ok()) {
        return authorized.status();
    }
    remember(publishers, session);

    switch (frame.op) {
        case Op::DefineClass: {
            auto definition = decode_class_definition(inner, limits);
            if (!definition.ok()) {
                return definition.status();
            }
            auto generation = runtime->define_class(session, definition.value());
            if (!generation.ok()) {
                return generation.status();
            }
            return encode_generation(generation.value());
        }
        case Op::DefineScope: {
            auto definition = decode_scope_definition(inner, limits);
            if (!definition.ok()) {
                return definition.status();
            }
            auto generation = runtime->define_scope(session, definition.value());
            if (!generation.ok()) {
                return generation.status();
            }
            return encode_generation(generation.value());
        }
        case Op::DefinePolicy: {
            auto definition = decode_policy_definition(inner, limits);
            if (!definition.ok()) {
                return definition.status();
            }
            auto generation = runtime->define_policy(session, definition.value());
            if (!generation.ok()) {
                return generation.status();
            }
            return encode_generation(generation.value());
        }
        case Op::DefineSubject: {
            auto definition = decode_subject_definition(inner, limits);
            if (!definition.ok()) {
                return definition.status();
            }
            auto generation = runtime->define_subject(session, definition.value());
            if (!generation.ok()) {
                return generation.status();
            }
            return encode_generation(generation.value());
        }
        case Op::Assign: {
            auto assignment = decode_assignment(inner, limits);
            if (!assignment.ok()) {
                return assignment.status();
            }
            auto generation = runtime->assign(session, assignment.value());
            if (!generation.ok()) {
                return generation.status();
            }
            return encode_generation(generation.value());
        }
        case Op::Retire: {
            auto decoded = decode_retire_request(inner, limits);
            if (!decoded.ok()) {
                return decoded.status();
            }
            auto generation = runtime->retire_assignment(session, decoded.value().first,
                                                             decoded.value().second);
            if (!generation.ok()) {
                return generation.status();
            }
            return encode_generation(generation.value());
        }
        case Op::Query: {
            auto query = decode_query(inner, limits);
            if (!query.ok()) {
                return query.status();
            }
            const PriorityDecision decision = runtime->evaluate(query.value());
            return encode_decision(decision);
        }
        case Op::AdvanceEpoch: {
            auto reason = decode_reason(inner, limits);
            if (!reason.ok()) {
                return reason.status();
            }
            auto epoch = runtime->advance_epoch(session, reason.value());
            if (!epoch.ok()) {
                return epoch.status();
            }
            return encode_epoch(epoch.value());
        }
        case Op::Fence: {
            auto request_fence = decode_fence_request(inner, limits);
            if (!request_fence.ok()) {
                return request_fence.status();
            }
            auto fenced = runtime->fence(session, request_fence.value().publisher,
                                              request_fence.value().boot,
                                              request_fence.value().reason);
            if (!fenced.ok()) {
                return fenced.status();
            }
            return std::string("");
        }
        case Op::Stats: {
            return encode_stats_reply(runtime->stats(), runtime->state_stats(),
                                      node_boot, node_id);
        }
        case Op::Checkpoint: {
            auto generation = runtime->checkpoint();
            if (!generation.ok()) {
                return generation.status();
            }
            return encode_generation(generation.value());
        }
        case Op::Integrity: {
            return encode_integrity_reply(runtime->integrity_report());
        }
        case Op::Audit: {
            // As many of the newest entries as one frame can carry, oldest first.
            const auto entries = runtime->audit(limits.max_audit_return);
            std::vector<std::string> blobs;
            std::size_t bytes = 4;
            for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
                std::string blob = encode_audit_entry(*it);
                bytes += 4 + blob.size();
                if (bytes > limits.max_frame_payload) {
                    break;
                }
                blobs.push_back(std::move(blob));
            }
            Encoder encoder;
            encoder.u32(static_cast<std::uint32_t>(blobs.size()));
            for (auto it = blobs.rbegin(); it != blobs.rend(); ++it) {
                encoder.str(*it);
            }
            return encoder.take();
        }
        case Op::Ping:
            return std::string("");
        case Op::Shutdown: {
            if (!options.allow_remote_shutdown) {
                return make_error(StatusCode::Unauthorized,
                                  "this node does not accept remote shutdown requests");
            }
            return std::string("");  // the connection stops the node once this is sent
        }
        case Op::Hello:
        case Op::HelloAck:
        case Op::Response:
        case Op::Error:
            break;
    }
    return make_error(StatusCode::ProtocolError,
                      "operation '" + std::string(to_string(frame.op)) +
                          "' is not valid in this position");
}

VoidResult FabricNode::Impl::send_error(std::intptr_t socket_handle, std::uint64_t request_id,
                                       StatusCode code, std::string_view message) const {
    const std::string payload = encode_error_reply(code, message);
    const std::string frame =
        encode_frame(FrameHeader{PRIORITY_FABRIC_FORMAT_VERSION, Op::Error, 0, request_id,
                                 static_cast<std::uint32_t>(payload.size())},
                     payload);
    // Bounded even without an idle timeout: a peer that takes no error is not waited for.
    const std::uint32_t bound = options.idle_timeout_ms != 0 ? options.idle_timeout_ms : 5000;
    return net::send_all(socket_handle, frame.data(), frame.size(), net::Wait{bound, &stopping});
}

VoidResult FabricNode::start() {
    if (!impl_) {
        return make_error(StatusCode::NotReady, "the node was never constructed");
    }
    Impl& impl = *impl_;
    std::lock_guard<std::mutex> stop_guard(impl.stop_mutex);
    std::lock_guard<std::mutex> guard(impl.bookkeeping);
    if (!impl.listening || impl.stopping) {
        return make_error(StatusCode::NotReady, "the node is not listening");
    }
    if (impl.owns_serve_thread || impl.accepting) {
        return make_error(StatusCode::AlreadyExists, "the node is already serving");
    }
    try {
        impl.serve_thread = std::thread([&impl]() { (void)impl.accept_loop(); });
    } catch (const std::exception& error) {
        return make_error(StatusCode::Internal,
                          std::string("cannot start the accept thread: ") + error.what());
    }
    impl.owns_serve_thread = true;
    return VoidResult{};
}

void FabricNode::stop() {
    if (impl_) {
        impl_->stop();
    }
}

void FabricNode::Impl::stop() {
    // No node worker ever calls stop(), so waiting here cannot deadlock the work being
    // awaited; it only makes a concurrent second call wait its turn.
    std::lock_guard<std::mutex> stop_guard(stop_mutex);

    // 1. everybody who waits for a socket looks at this flag; nobody else touches their sockets
    stopping = true;

    // 2. the accept loop ends first, so that no connection can be added behind this call
    std::thread serving;
    {
        std::lock_guard<std::mutex> guard(bookkeeping);
        serving = std::move(serve_thread);
        owns_serve_thread = false;
    }
    if (serving.joinable()) {
        serving.join();
    }
    std::vector<Worker> remaining;
    {
        std::unique_lock<std::mutex> guard(bookkeeping);
        accept_ended.wait(guard, [this]() { return !accepting; });
        listening = false;
        remaining = std::move(workers);
        workers.clear();
    }
    listener.close();

    // 3. join outside the bookkeeping lock
    for (auto& worker : remaining) {
        if (worker.thread.joinable()) {
            worker.thread.join();
        }
    }

    if (runtime) {
        (void)runtime->close();
    }
}

std::uint16_t FabricNode::port() const noexcept {
    return impl_ ? impl_->listener.port() : 0;
}

const std::string& FabricNode::bind_address() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->listener.address() : empty;
}

const PublisherId& FabricNode::node_id() const noexcept {
    return impl_->node_id;
}

const BootId& FabricNode::node_boot() const noexcept {
    return impl_->node_boot;
}

FabricRuntime* FabricNode::runtime() noexcept {
    return impl_ ? impl_->runtime.get() : nullptr;
}

const FabricRuntime* FabricNode::runtime() const noexcept {
    return impl_ ? impl_->runtime.get() : nullptr;
}

std::uint64_t FabricNode::connections_accepted() const noexcept {
    return impl_ ? impl_->connections_accepted.load() : 0;
}

std::uint32_t FabricNode::active_connections() const noexcept {
    return impl_ ? impl_->active_connections.load() : 0;
}

}  // namespace pf
