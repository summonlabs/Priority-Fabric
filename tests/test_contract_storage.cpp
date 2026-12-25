// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// What the durable store promises: everything it accepts can be read back, everything it
// confirms survives, nothing it refused comes back, and damage is reported instead of being
// cut away.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <csignal>
#include <sys/resource.h>
#endif

#include "framework.hpp"
#include "multiprocess/process.hpp"
#include "priority_fabric/codec.hpp"
#include "priority_fabric/durability.hpp"
#include "priority_fabric/model_codec.hpp"
#include "support.hpp"

using namespace pftest;

namespace {

using Path = std::filesystem::path;

constexpr std::uint64_t kCommitRecordBytes =
    pf::DurableLayout::kRecordOverheadBytes + 8 + pf::Digest::kSize;

Path state_of(const Fabric& fabric) {
    return fabric.directory.path() / "state";
}

Path segment_of(const Fabric& fabric, std::uint32_t index) {
    return state_of(fabric) / pf::DurableLayout::journal_segment_name(index);
}

std::string read_file(const Path& path) {
    std::string content(std::filesystem::file_size(path), '\0');
    std::ifstream stream(path, std::ios::binary);
    stream.read(content.data(), static_cast<std::streamsize>(content.size()));
    return content;
}

void write_file(const Path& path, const std::string& content) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(content.data(), static_cast<std::streamsize>(content.size()));
}

/// Opens the store of \p fabric again and asks for authority like a restarted publisher.
bool reopen(Fabric& fabric, const pf::BootId& boot, const pf::Limits& limits = pf::Limits{},
            bool advance_epoch = false) {
    (void)fabric.runtime.close();
    pf::FabricRuntime::Options options;
    options.state_dir = state_of(fabric);
    options.limits = limits;
    options.fail_on_degraded = true;
    options.advance_epoch_on_open = advance_epoch;
    auto opened = pf::FabricRuntime::open(options);
    if (!opened.ok()) {
        note("reopen failed: " + opened.status().to_string());
        return false;
    }
    fabric.runtime = std::move(opened.value());
    auto session = fabric.runtime.grant_authority(publisher_id("test.publisher"), boot);
    if (!session.ok()) {
        note("grant failed: " + session.status().to_string());
        return false;
    }
    fabric.session = session.value();
    return true;
}

bool reopen(Fabric& fabric) {
    return reopen(fabric, fabric.boot);
}

bool has_class(const Fabric& fabric, const std::string& name) {
    return fabric.runtime.class_definition(class_id(name)).ok();
}

bool define(Fabric& fabric, const std::string& name, std::uint32_t rank) {
    auto defined = fabric.runtime.define_class(fabric.session, make_class(name, rank));
    if (!defined.ok()) {
        note("define " + name + ": " + defined.status().to_string());
    }
    return defined.ok();
}

bool integrity_holds(const Fabric& fabric) {
    const pf::IntegrityReport report = fabric.runtime.integrity_report();
    if (!report.ok) {
        note("integrity: " + report.detail);
    }
    return report.ok;
}

/// Opens a closed store without asking for authority and returns its health.
pf::Health health_after_open(const Fabric& fabric) {
    pf::FabricRuntime::Options options;
    options.state_dir = state_of(fabric);
    auto opened = pf::FabricRuntime::open(options);
    if (!opened.ok()) {
        note("open failed: " + opened.status().to_string());
        return pf::Health::Degraded;
    }
    return opened.value().health();
}

/// Lets writes to a file fail from a given offset on.
class WriteBarrier {
public:
    WriteBarrier(const Path& path, std::uint64_t offset) {
#if defined(_WIN32)
        handle_ = ::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        active_ = handle_ != INVALID_HANDLE_VALUE &&
                  ::LockFile(handle_, static_cast<DWORD>(offset), 0, 1u << 20, 0) != 0;
#else
        (void)path;
        std::signal(SIGXFSZ, SIG_IGN);
        active_ = ::getrlimit(RLIMIT_FSIZE, &previous_) == 0;
        rlimit limited = previous_;
        limited.rlim_cur = static_cast<rlim_t>(offset);
        active_ = active_ && ::setrlimit(RLIMIT_FSIZE, &limited) == 0;
#endif
    }
    ~WriteBarrier() {
#if defined(_WIN32)
        if (handle_ != INVALID_HANDLE_VALUE) {
            (void)::CloseHandle(handle_);
        }
#else
        (void)::setrlimit(RLIMIT_FSIZE, &previous_);
#endif
    }
    WriteBarrier(const WriteBarrier&) = delete;
    WriteBarrier& operator=(const WriteBarrier&) = delete;

    [[nodiscard]] bool active() const noexcept { return active_; }

private:
#if defined(_WIN32)
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    rlimit previous_{};
#endif
    bool active_ = false;
};

}  // namespace

PF_TEST(contract_storage, a_refused_writer_leaves_no_trace_in_the_store) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-refused"));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    const std::string before = read_file(segment_of(fabric, 0));

    pf::Session stale = fabric.session;
    stale.token.value += 7;
    PF_REQUIRE_FAILS(fabric.runtime.define_class(stale, make_class("net.stale", 700)),
                     pf::StatusCode::Fenced);
    PF_CHECK(read_file(segment_of(fabric, 0)) == before);

    PF_REQUIRE(define(fabric, "net.silver", 500));
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(has_class(fabric, "net.silver"));
    PF_CHECK(!has_class(fabric, "net.stale"));
    PF_CHECK(integrity_holds(fabric));
}

PF_TEST(contract_storage, work_after_an_unfinished_attempt_survives_the_next_restart) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-unfinished"));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    PF_REQUIRE(define(fabric, "net.lost", 800));
    PF_REQUIRE_OK(fabric.runtime.close());

    // A crash between the two records: the pending one is durable, its commit is not.
    const Path journal = segment_of(fabric, 0);
    const std::string content = read_file(journal);
    write_file(journal, content.substr(0, content.size() - kCommitRecordBytes));

    PF_REQUIRE(reopen(fabric));
    PF_CHECK(!has_class(fabric, "net.lost"));
    PF_REQUIRE(define(fabric, "net.silver", 500));
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(has_class(fabric, "net.gold"));
    PF_CHECK(has_class(fabric, "net.silver"));
    PF_CHECK(!has_class(fabric, "net.lost"));
}

PF_TEST(contract_storage, a_failed_commit_is_neither_visible_nor_remembered) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-failed-commit"));
    const Path journal = segment_of(fabric, 0);
    PF_REQUIRE(define(fabric, "net.one", 901));
    const std::uint64_t first = std::filesystem::file_size(journal);
    PF_REQUIRE(define(fabric, "net.two", 902));
    const std::uint64_t second = std::filesystem::file_size(journal);
    const pf::Generation generation = fabric.runtime.state_generation();
    {
        // Room for the pending record of one more class of the same size, none for its commit.
        const WriteBarrier barrier(journal, second + (second - first) - kCommitRecordBytes);
        PF_REQUIRE(barrier.active());
        PF_REQUIRE_FAILS(fabric.runtime.define_class(fabric.session, make_class("net.six", 903)),
                         pf::StatusCode::IoError);
        PF_CHECK(!has_class(fabric, "net.six"));
        PF_CHECK(fabric.runtime.state_generation() == generation);
    }
    PF_CHECK(std::filesystem::file_size(journal) == second);
    PF_REQUIRE(define(fabric, "net.ten", 904));
    PF_CHECK(integrity_holds(fabric));
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(has_class(fabric, "net.two"));
    PF_CHECK(has_class(fabric, "net.ten"));
    PF_CHECK(!has_class(fabric, "net.six"));
}

PF_TEST(contract_storage, a_node_can_take_over_its_store_again_and_again) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-takeover"));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    for (int round = 0; round < 4; ++round) {
        const pf::FabricEpoch before = fabric.runtime.epoch();
        PF_REQUIRE(reopen(fabric, fabric.boot, pf::Limits{}, /*advance_epoch=*/true));
        PF_CHECK(fabric.runtime.epoch() > before);
        PF_CHECK(has_class(fabric, "net.gold"));
    }
    PF_CHECK(integrity_holds(fabric));
}

PF_TEST(contract_storage, a_reason_that_could_not_be_read_back_is_refused) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-reason"));
    const std::string reason(600, 'r');
    PF_REQUIRE_FAILS(fabric.runtime.fence(fabric.session, publisher_id("other.publisher"),
                                          boot_for("storage-reason/other"), reason),
                     pf::StatusCode::LimitExceeded);
    PF_REQUIRE_FAILS(fabric.runtime.advance_epoch(fabric.session, reason),
                     pf::StatusCode::LimitExceeded);
    PF_REQUIRE_OK(fabric.runtime.advance_epoch(fabric.session, "planned"));
    PF_REQUIRE(reopen(fabric));
}

PF_TEST(contract_storage, a_small_note_bound_does_not_lock_the_fabric_out) {
    pf::Limits limits;
    limits.max_note_length = 8;
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-small-note", limits));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    PF_REQUIRE(reopen(fabric, fabric.boot, limits, /*advance_epoch=*/true));
    PF_REQUIRE(reopen(fabric, fabric.boot, limits));
    PF_CHECK(has_class(fabric, "net.gold"));
}

PF_TEST(contract_storage, a_snapshot_keeps_every_incarnation_the_journal_held) {
    pf::Limits limits;
    limits.max_publishers = 2;
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-incarnations", limits));
    for (int i = 0; i < 4; ++i) {
        PF_REQUIRE_OK(fabric.runtime.grant_authority(
            publisher_id("test.publisher"),
            boot_for("storage-incarnations/" + std::to_string(i))));
    }
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE(reopen(fabric, boot_for("storage-incarnations/3"), limits));
    PF_CHECK(fabric.runtime.authority_state(publisher_id("test.publisher"), fabric.boot).ok());
    for (int i = 0; i < 4; ++i) {
        PF_CHECK(fabric.runtime
                     .authority_state(publisher_id("test.publisher"),
                                      boot_for("storage-incarnations/" + std::to_string(i)))
                     .ok());
    }
}

PF_TEST(contract_storage, a_damaged_header_is_never_cut_away) {
    // Offsets in the record header: magic, format, kind, payload length.
    for (const std::uint64_t offset : std::vector<std::uint64_t>{0, 4, 6, 18}) {
        Fabric fabric;
        PF_REQUIRE(open_fabric(fabric, "storage-header"));
        const std::uint64_t start = std::filesystem::file_size(segment_of(fabric, 0));
        PF_REQUIRE(define(fabric, "net.gold", 900));
        PF_REQUIRE(define(fabric, "net.silver", 500));
        PF_REQUIRE_OK(fabric.runtime.close());

        const Path journal = segment_of(fabric, 0);
        std::string content = read_file(journal);
        const std::size_t at = start + offset;
        content[at] = static_cast<char>(content[at] ^ 0x05);
        write_file(journal, content);

        PF_CHECK(health_after_open(fabric) == pf::Health::Degraded);
        // Two confirmed definitions are behind the damage; the file is evidence.
        PF_CHECK(read_file(journal) == content);
    }
}

PF_TEST(contract_storage, smaller_limits_do_not_erase_a_larger_record) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-smaller-limits"));
    pf::PriorityClassDef wide = make_class("net.wide", 900);
    wide.description = std::string(900, 'w');
    PF_REQUIRE_OK(fabric.runtime.define_class(fabric.session, wide));
    PF_REQUIRE_OK(fabric.runtime.close());

    pf::FabricRuntime::Options options;
    options.state_dir = state_of(fabric);
    options.limits.max_record_payload = 512;
    {
        auto opened = pf::FabricRuntime::open(options);
        PF_CHECK(!opened.ok() || opened.value().health() == pf::Health::Degraded);
    }
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(has_class(fabric, "net.wide"));
}

PF_TEST(contract_storage, a_missing_journal_is_not_an_empty_store) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-missing-journal"));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    PF_REQUIRE_OK(fabric.runtime.close());
    PF_REQUIRE(std::filesystem::remove(segment_of(fabric, 0)));
    PF_CHECK(health_after_open(fabric) == pf::Health::Degraded);
    // Looking at it does not turn it into an empty one either.
    PF_CHECK(health_after_open(fabric) == pf::Health::Degraded);
}

PF_TEST(contract_storage, a_snapshot_without_its_manifest_is_not_replaced) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-orphan-snapshot"));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE_OK(fabric.runtime.close());
    PF_REQUIRE(std::filesystem::remove(state_of(fabric) / pf::DurableLayout::kManifestName));
    PF_REQUIRE(std::filesystem::remove(segment_of(fabric, 1)));

    pf::FabricRuntime::Options options;
    options.state_dir = state_of(fabric);
    options.create_if_missing = true;
    const auto opened = pf::FabricRuntime::open(options);
    PF_REQUIRE_FAILS(opened, pf::StatusCode::Corrupt);
}

PF_TEST(contract_storage, a_crash_between_snapshot_and_manifest_recovers) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-interrupted"));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE(define(fabric, "net.silver", 500));

    const Path manifest = state_of(fabric) / pf::DurableLayout::kManifestName;
    const Path snapshot = state_of(fabric) / pf::DurableLayout::kSnapshotName;
    const std::string old_manifest = read_file(manifest);
    const std::string old_snapshot = read_file(snapshot);
    const std::string old_journal = read_file(segment_of(fabric, 1));
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE_OK(fabric.runtime.close());
    const std::string new_manifest = read_file(manifest);

    // The second checkpoint replaced the snapshot and got no further.
    write_file(manifest, old_manifest);
    write_file(segment_of(fabric, 1), old_journal);
    PF_REQUIRE(std::filesystem::remove(segment_of(fabric, 2)));
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(has_class(fabric, "net.gold"));
    PF_CHECK(has_class(fabric, "net.silver"));
    PF_REQUIRE(define(fabric, "net.bronze", 300));
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(has_class(fabric, "net.bronze"));
    PF_CHECK(integrity_holds(fabric));
    PF_REQUIRE_OK(fabric.runtime.close());

    // The other way round is not a crash: an older snapshot never stands in for a newer one.
    write_file(manifest, new_manifest);
    write_file(snapshot, old_snapshot);
    write_file(segment_of(fabric, 2), std::string{});
    PF_CHECK(health_after_open(fabric) == pf::Health::Degraded);
}

PF_TEST(contract_storage, a_crash_before_the_next_segment_exists_loses_no_later_work) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-next-segment"));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    const std::string old_journal = read_file(segment_of(fabric, 0));
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE_OK(fabric.runtime.close());

    // The manifest names the next segment, the crash came before it was created.
    write_file(segment_of(fabric, 0), old_journal);
    PF_REQUIRE(std::filesystem::remove(segment_of(fabric, 1)));
    PF_REQUIRE(reopen(fabric));
    PF_REQUIRE(define(fabric, "net.silver", 500));
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(has_class(fabric, "net.gold"));
    PF_CHECK(has_class(fabric, "net.silver"));
}

PF_TEST(contract_storage, checkpoints_do_not_use_up_the_store) {
    pf::Limits limits;
    limits.max_journal_segments = 3;
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-checkpoints", limits));
    for (std::uint32_t round = 0; round < 8; ++round) {
        PF_REQUIRE(define(fabric, "net.class" + std::to_string(round), 100 + round));
        PF_REQUIRE_OK(fabric.runtime.checkpoint());
    }
    PF_REQUIRE(reopen(fabric, fabric.boot, limits));
    PF_CHECK_EQ(fabric.runtime.state_stats().classes, std::uint64_t{8});
}

PF_TEST(contract_storage, a_full_snapshot_can_be_read_back) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-full"));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE_OK(fabric.runtime.close());
    const std::uint64_t file =
        std::filesystem::file_size(state_of(fabric) / pf::DurableLayout::kSnapshotName);

    // The bound applies to the state image; the file adds its header and its tag.
    pf::FabricRuntime::Options options;
    options.state_dir = state_of(fabric);
    options.limits.max_state_bytes = file - 20;
    const auto opened = pf::FabricRuntime::open(options);
    PF_REQUIRE_OK(opened);
    PF_CHECK(opened.value().class_definition(class_id("net.gold")).ok());
}

PF_TEST(contract_storage, a_reader_without_the_lock_changes_nothing) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-reader"));
    PF_REQUIRE(define(fabric, "net.gold", 900));

    pf::FabricRuntime::Options options;
    options.state_dir = state_of(fabric);
    options.create_if_missing = true;
    options.exclusive_lock = false;
    const Path journal = segment_of(fabric, 0);
    const std::string intact = read_file(journal);
    {
        // The owner is in the middle of an append while the reader looks.
        std::ofstream stream(journal, std::ios::binary | std::ios::app);
        stream.write(intact.data(), 40);
        stream.close();
        auto reader = pf::FabricRuntime::open(options);
        PF_REQUIRE_OK(reader);
        PF_CHECK(reader.value().class_definition(class_id("net.gold")).ok());
        PF_CHECK(reader.value().integrity_report().ok);
        PF_CHECK_EQ(reader.value().integrity_report().unfinished_attempts, std::uint64_t{1});
        PF_CHECK(!reader.value()
                      .grant_authority(publisher_id("reader.publisher"), boot_for("reader"))
                      .ok());
        PF_CHECK(!reader.value().checkpoint().ok());
        PF_CHECK(read_file(journal) == intact + intact.substr(0, 40));
        std::filesystem::resize_file(journal, intact.size());

        // The owner goes on; the reader's own view stays valid.
        PF_REQUIRE(define(fabric, "net.silver", 500));
        PF_CHECK(reader.value().integrity_report().ok);
    }
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(has_class(fabric, "net.silver"));

    options.state_dir = fabric.directory.path() / "nowhere";
    PF_REQUIRE_FAILS(pf::FabricRuntime::open(options), pf::StatusCode::NotFound);
    PF_CHECK(!std::filesystem::exists(options.state_dir));
}

PF_TEST(contract_storage, the_tool_reads_a_live_store_without_writing_to_it) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-tool"));
    PF_REQUIRE(define(fabric, "net.gold", 900));
    const std::string before = read_file(segment_of(fabric, 0));
    const std::vector<std::vector<std::string>> commands = {{"class", "list"}, {"verify"}};
    for (const auto& command : commands) {
        std::vector<std::string> arguments = {"--state", state_of(fabric).string(), "--shared"};
        arguments.insert(arguments.end(), command.begin(), command.end());
        auto tool = ChildProcess::spawn(PF_CTL_EXECUTABLE, arguments,
                                        fabric.directory.path() / "tool.log");
        PF_REQUIRE_OK(tool);
        const int code = tool.value().wait();
        if (code != 0) {
            note("pfctl: " + tool.value().output());
        }
        PF_CHECK_EQ(code, 0);
        PF_CHECK(read_file(segment_of(fabric, 0)) == before);
    }
}

PF_TEST(contract_storage, integrity_holds_after_a_refusal_and_after_a_new_incarnation) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-integrity"));
    PF_REQUIRE_FAILS(fabric.runtime.assign(fabric.session, make_assignment("a.ghost", "ghost",
                                                                           "root", "net.gold")),
                     pf::StatusCode::NotFound);
    PF_REQUIRE(define(fabric, "net.gold", 900));
    PF_CHECK(integrity_holds(fabric));

    PF_REQUIRE(reopen(fabric, boot_for("storage-integrity/next")));
    PF_CHECK(integrity_holds(fabric));
}

PF_TEST(contract_storage, integrity_names_the_missing_flush) {
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "storage-unflushed", pf::Limits{}, /*fsync=*/false));
    const pf::IntegrityReport report = fabric.runtime.integrity_report();
    PF_CHECK(report.ok);
    PF_CHECK(report.detail.find("durability is downgraded") != std::string::npos);
}

PF_TEST(contract_storage, names_outside_the_code_page_are_ordinary_names) {
    const ScratchDirectory directory("storage-names");
    const Path state = directory.path() / Path(u8"\u72b6\u614b-\u0441\u0442\u0430\u043d");
    pf::FabricRuntime::Options options;
    options.state_dir = state;
    PF_REQUIRE_FAILS(pf::FabricRuntime::open(options), pf::StatusCode::NotFound);
    options.create_if_missing = true;
    PF_REQUIRE_OK(pf::FabricRuntime::open(options));
    write_file(state / Path(u8"\u8bfb\u6211-\u043f\u0440.txt"), "not ours");
    PF_REQUIRE_OK(pf::FabricRuntime::open(options));
}

PF_TEST(contract_storage, one_value_has_one_encoding) {
    pf::Encoder query;
    query.str("tenant.acme");
    query.u64(0);
    query.str("root");
    query.boolean(false);
    query.u64(5);  // an epoch that the flag before it says is absent
    query.u64(0);
    query.u64(0);
    query.boolean(false);
    query.u32(8);
    query.u64(0);
    PF_REQUIRE_FAILS(pf::decode_query(query.buffer(), pf::Limits{}),
                     pf::StatusCode::ProtocolError);

    pf::Encoder entry;
    entry.u64(1);
    entry.str("assign");
    entry.u16(0);
    entry.str("accepted");
    entry.str(pf::encode_provenance(pf::Provenance{}) + "x");
    entry.u64(1);
    entry.raw(pf::Digest{}.bytes.data(), pf::Digest::kSize);
    pf::Decoder decoder(entry.buffer().data(), entry.size(), pf::Limits{});
    PF_REQUIRE_FAILS(pf::decode_audit_entry(decoder), pf::StatusCode::ProtocolError);
}
