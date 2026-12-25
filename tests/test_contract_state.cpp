// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Promises about authority, mutations and the state they leave behind: what is refused leaves
// no trace in the store, and what is accepted can be read back and answers the same way.

#include <cstdint>
#include <filesystem>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "framework.hpp"
#include "priority_fabric/durability.hpp"
#include "support.hpp"

namespace {

using pftest::assignment_id;
using pftest::boot_for;
using pftest::class_id;
using pftest::Fabric;
using pftest::make_assignment;
using pftest::make_class;
using pftest::make_scope;
using pftest::make_subject;
using pftest::open_fabric;
using pftest::policy_id;
using pftest::publisher_id;
using pftest::scope_id;
using pftest::subject_id;

std::filesystem::path journal_of(const Fabric& fabric) {
    return fabric.directory.path() / "state" / pf::DurableLayout::journal_segment_name(0);
}

std::uint64_t bytes_of(const std::filesystem::path& path) {
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    return ec ? 0 : size;
}

/// Closes the runtime and opens the same directory again, without asking for authority.
bool reopen(Fabric& fabric, const pf::Limits& limits = pf::Limits{}, bool advance_epoch = false,
            bool allow_new_publishers = true) {
    (void)fabric.runtime.close();
    pf::FabricRuntime::Options options;
    options.state_dir = fabric.directory.path() / "state";
    options.limits = limits;
    options.instance_boot_id = boot_for("contract-state/reopened");
    options.advance_epoch_on_open = advance_epoch;
    options.allow_new_publishers = allow_new_publishers;
    auto opened = pf::FabricRuntime::open(options);
    if (!opened.ok()) {
        pftest::note("open: " + opened.status().to_string());
        return false;
    }
    fabric.runtime = std::move(opened.value());
    if (fabric.runtime.health() != pf::Health::Healthy) {
        pftest::note("health: " + fabric.runtime.health_detail());
    }
    return true;
}

pf::PriorityDecision ask(Fabric& fabric, const char* subject, const char* scope) {
    pf::PriorityQuery query;
    query.subject = subject_id(subject);
    query.scope = scope_id(scope);
    return fabric.runtime.evaluate(query);
}

/// Two classes, one scope, two subjects.
bool build(Fabric& fabric, const char* label, const pf::Limits& limits = pf::Limits{}) {
    return open_fabric(fabric, label, limits) &&
           fabric.runtime.define_class(fabric.session, make_class("net.gold", 900)).ok() &&
           fabric.runtime.define_class(fabric.session, make_class("net.silver", 500)).ok() &&
           fabric.runtime.define_scope(fabric.session, make_scope("root")).ok() &&
           fabric.runtime.define_subject(fabric.session, make_subject("tenant.a")).ok() &&
           fabric.runtime.define_subject(fabric.session, make_subject("tenant.b")).ok();
}

}  // namespace

// ---- what is refused leaves nothing behind ------------------------------------------------

PF_TEST(contract_state, a_write_without_authority_never_reaches_the_journal) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-refused"));
    const std::uint64_t before = bytes_of(journal_of(fabric));

    pf::Session stale = fabric.session;
    stale.token = pf::FencingToken{stale.token.value + 7};
    PF_REQUIRE_FAILS(fabric.runtime.define_class(stale, make_class("net.stale", 100)),
                     pf::StatusCode::Fenced);
    pf::Session old_epoch = fabric.session;
    old_epoch.epoch = pf::FabricEpoch{old_epoch.epoch.value + 1};
    PF_REQUIRE_FAILS(fabric.runtime.advance_epoch(old_epoch, "late"), pf::StatusCode::StaleEpoch);
    PF_CHECK_EQ(bytes_of(journal_of(fabric)), before);

    // The next accepted change and the next start are not affected by the refused ones.
    PF_REQUIRE_OK(fabric.runtime.define_class(fabric.session, make_class("net.after", 200)));
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(fabric.runtime.health() == pf::Health::Healthy);
    PF_CHECK(fabric.runtime.class_definition(class_id("net.after")).ok());
    PF_CHECK(!fabric.runtime.class_definition(class_id("net.stale")).ok());
}

PF_TEST(contract_state, a_reason_that_cannot_be_read_back_is_refused) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-reason"));
    const std::string endless(pf::Limits{}.max_note_length + 1u, 'r');
    const pf::BootId other = boot_for("state-reason/other");
    PF_CHECK(!fabric.runtime.fence(fabric.session, publisher_id("other.publisher"), other, endless)
                  .ok());
    PF_CHECK(!fabric.runtime.advance_epoch(fabric.session, endless).ok());
    const std::string longest(pf::Limits{}.max_note_length, 'r');
    PF_REQUIRE_OK(
        fabric.runtime.fence(fabric.session, publisher_id("other.publisher"), other, longest));
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(fabric.runtime.health() == pf::Health::Healthy);
}

PF_TEST(contract_state, a_low_note_limit_does_not_make_the_store_unreadable) {
    pf::Limits limits;
    limits.max_note_length = 8;  // shorter than the reasons the fabric records by itself
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-note-limit", limits));
    PF_REQUIRE_OK(fabric.runtime.advance_epoch(fabric.session, ""));
    PF_REQUIRE(reopen(fabric, limits));
    PF_CHECK(fabric.runtime.health() == pf::Health::Healthy);
}

PF_TEST(contract_state, an_identifier_above_the_configured_length_is_refused) {
    pf::Limits limits;
    limits.max_id_length = 24;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-id", limits));
    // Parsed under the default bound of 128 bytes, offered to a fabric that allows 24.
    PF_REQUIRE_FAILS(
        fabric.runtime.define_subject(
            fabric.session, make_subject("tenant.with-a-name-of-more-than-24-bytes")),
        pf::StatusCode::LimitExceeded);
    PF_REQUIRE(reopen(fabric, limits));
    PF_CHECK(fabric.runtime.health() == pf::Health::Healthy);
}

PF_TEST(contract_state, refusals_stay_out_of_the_durable_image) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-refusals"));
    PF_REQUIRE_FAILS(fabric.runtime.assign(fabric.session, make_assignment("a.ghost", "tenant.ghost",
                                                                           "root", "net.gold")),
                     pf::StatusCode::NotFound);
    PF_REQUIRE_OK(fabric.runtime.assign(
        fabric.session, make_assignment("a.gold", "tenant.a", "root", "net.gold")));

    // The audit shows the refusal before the change that followed it.
    const auto audit = fabric.runtime.audit(2);
    PF_REQUIRE(audit.size() == 2);
    PF_CHECK(audit[0].result == pf::StatusCode::NotFound);
    PF_CHECK(audit[1].result == pf::StatusCode::Ok);

    // A healthy store is reported as healthy although somebody was refused.
    const pf::IntegrityReport report = fabric.runtime.integrity_report();
    if (!report.ok) {
        pftest::note("integrity: " + report.detail);
    }
    PF_CHECK(report.ok);

    // Refusals live as long as the process; a checkpoint does not make them durable.
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE(reopen(fabric));
    for (const auto& entry : fabric.runtime.audit(200)) {
        PF_CHECK(entry.result == pf::StatusCode::Ok);
    }
}

PF_TEST(contract_state, refusals_do_not_push_accepted_changes_out_of_the_audit) {
    pf::Limits limits;
    limits.max_audit_entries = 16;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-audit-ring", limits));
    for (int i = 0; i < 40; ++i) {
        PF_CHECK(!fabric.runtime
                      .assign(fabric.session,
                              make_assignment("a.ghost", "tenant.ghost", "root", "net.gold"))
                      .ok());
    }
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE(reopen(fabric, limits));
    bool defined = false;
    for (const auto& entry : fabric.runtime.audit(200)) {
        defined = defined || entry.op == "define_subject";
    }
    PF_CHECK(defined);
}

// ---- authority ---------------------------------------------------------------------------

PF_TEST(contract_state, a_store_survives_every_takeover_by_a_node) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-takeovers"));
    const std::uint64_t epoch = fabric.runtime.epoch().value;
    for (std::uint64_t start = 1; start <= 3; ++start) {
        PF_REQUIRE(reopen(fabric, pf::Limits{}, /*advance_epoch=*/true));
        PF_REQUIRE(fabric.runtime.health() == pf::Health::Healthy);
        PF_CHECK_EQ(fabric.runtime.epoch().value, epoch + start);
    }
    PF_CHECK(fabric.runtime.class_definition(class_id("net.gold")).ok());
}

PF_TEST(contract_state, a_takeover_marks_the_previous_incarnation_superseded) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-superseded"));
    PF_REQUIRE_OK(fabric.runtime.grant_authority(publisher_id("test.publisher"),
                                                 boot_for("state-superseded/next")));
    auto previous = fabric.runtime.authority_state(publisher_id("test.publisher"), fabric.boot);
    PF_REQUIRE_OK(previous);
    PF_CHECK(previous.value() == pf::AuthorityState::Superseded);
}

PF_TEST(contract_state, a_takeover_after_a_restart_equals_its_replay) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-restart"));
    PF_REQUIRE(reopen(fabric));
    PF_REQUIRE_OK(fabric.runtime.grant_authority(publisher_id("test.publisher"),
                                                 boot_for("state-restart/next")));
    const pf::IntegrityReport report = fabric.runtime.integrity_report();
    if (!report.ok) {
        pftest::note("integrity: " + report.detail);
    }
    PF_CHECK(report.ok);
}

PF_TEST(contract_state, incarnations_of_few_publishers_survive_a_checkpoint) {
    pf::Limits limits;
    limits.max_publishers = 2;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-incarnations", limits));
    for (int i = 0; i < 4; ++i) {
        PF_REQUIRE_OK(fabric.runtime.grant_authority(
            publisher_id("test.publisher"),
            boot_for("state-incarnations/" + std::to_string(i))));
    }
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE(reopen(fabric, limits));
    PF_CHECK(fabric.runtime.health() == pf::Health::Healthy);
    PF_CHECK(fabric.runtime.class_definition(class_id("net.gold")).ok());
}

PF_TEST(contract_state, the_number_of_publishers_is_bounded) {
    pf::Limits limits;
    limits.max_publishers = 2;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-publishers", limits));
    PF_REQUIRE_OK(fabric.runtime.grant_authority(publisher_id("second.publisher"),
                                                 boot_for("state-publishers/second")));
    PF_REQUIRE_FAILS(fabric.runtime.grant_authority(publisher_id("third.publisher"),
                                                    boot_for("state-publishers/third")),
                     pf::StatusCode::LimitExceeded);
    PF_REQUIRE_FAILS(fabric.runtime.fence(fabric.session, publisher_id("third.publisher"),
                                          boot_for("state-publishers/third"), "never seen"),
                     pf::StatusCode::LimitExceeded);
    PF_CHECK_EQ(fabric.runtime.state_stats().publishers, std::uint64_t{2});
}

PF_TEST(contract_state, a_publisher_may_restart_more_often_than_its_records_are_kept) {
    pf::Limits limits;
    limits.max_boots_per_publisher = 4;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-restarts", limits));
    const pf::BootId banned = boot_for("state-restarts/banned");
    PF_REQUIRE_OK(
        fabric.runtime.fence(fabric.session, publisher_id("test.publisher"), banned, "banned"));

    pf::BootId latest;
    for (int i = 0; i < 12; ++i) {
        if (i == 6) {
            PF_REQUIRE(reopen(fabric, limits));
            // The incarnation that is already recorded needs no further record.
            PF_REQUIRE_OK(fabric.runtime.grant_authority(publisher_id("test.publisher"), latest));
        }
        latest = boot_for("state-restarts/" + std::to_string(i));
        auto granted = fabric.runtime.grant_authority(publisher_id("test.publisher"), latest);
        PF_REQUIRE_OK(granted);
        PF_REQUIRE_OK(fabric.runtime.define_class(
            granted.value(),
            make_class("net.start" + std::to_string(i), 1000u + static_cast<std::uint32_t>(i))));
    }
    // A fence is final and never makes room.
    PF_REQUIRE_FAILS(fabric.runtime.grant_authority(publisher_id("test.publisher"), banned),
                     pf::StatusCode::Fenced);
    PF_CHECK(fabric.runtime.integrity_report().ok);
    PF_REQUIRE_OK(fabric.runtime.checkpoint());
    PF_REQUIRE(reopen(fabric, limits));
    PF_REQUIRE_FAILS(fabric.runtime.grant_authority(publisher_id("test.publisher"), banned),
                     pf::StatusCode::Fenced);
    PF_CHECK_EQ(fabric.runtime.state_stats().publishers, std::uint64_t{1});
}

PF_TEST(contract_state, a_fence_does_not_register_a_publisher) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-stranger"));
    PF_REQUIRE_OK(fabric.runtime.fence(fabric.session, publisher_id("stranger.publisher"),
                                       boot_for("state-stranger/one"), "never seen"));
    PF_REQUIRE(reopen(fabric, pf::Limits{}, false, /*allow_new_publishers=*/false));
    PF_REQUIRE_OK(fabric.runtime.grant_authority(publisher_id("test.publisher"), fabric.boot));
    PF_REQUIRE_FAILS(fabric.runtime.grant_authority(publisher_id("stranger.publisher"),
                                                    boot_for("state-stranger/two")),
                     pf::StatusCode::Unauthorized);
}

// ---- definitions and assignments ------------------------------------------------------------

PF_TEST(contract_state, an_assignment_that_moves_leaves_its_former_subject) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-moved"));
    PF_REQUIRE_OK(fabric.runtime.assign(
        fabric.session, make_assignment("a.gold", "tenant.a", "root", "net.gold")));
    PF_REQUIRE_OK(fabric.runtime.assign(
        fabric.session, make_assignment("a.gold", "tenant.b", "root", "net.gold")));
    PF_CHECK(ask(fabric, "tenant.a", "root").outcome == pf::Outcome::Unknown);
    PF_CHECK(ask(fabric, "tenant.b", "root").outcome == pf::Outcome::Assigned);
}

PF_TEST(contract_state, a_new_generation_of_an_assignment_is_counted_once) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-regenerated"));
    PF_REQUIRE_OK(fabric.runtime.assign(
        fabric.session, make_assignment("a.main", "tenant.a", "root", "net.gold")));
    PF_REQUIRE_OK(fabric.runtime.assign(
        fabric.session, make_assignment("a.main", "tenant.a", "root", "net.silver")));
    PF_REQUIRE_OK(fabric.runtime.retire_assignment(fabric.session, assignment_id("a.main"), "over"));
    // One retired assignment is one piece of refused evidence.
    PF_CHECK_EQ(ask(fabric, "tenant.a", "root").rejected_evidence.size(), std::size_t{1});
}

PF_TEST(contract_state, subject_chains_are_bounded_at_definition) {
    pf::Limits limits;
    limits.max_inheritance_depth = 3;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-subject-depth", limits));
    PF_REQUIRE_OK(fabric.runtime.define_subject(fabric.session, make_subject("s0")));
    PF_REQUIRE_OK(fabric.runtime.define_subject(fabric.session, make_subject("s1", {"s0"})));
    PF_REQUIRE_OK(fabric.runtime.define_subject(fabric.session, make_subject("s2", {"s1"})));
    PF_REQUIRE_OK(fabric.runtime.define_subject(fabric.session, make_subject("s3", {"s2"})));
    PF_REQUIRE_OK(fabric.runtime.assign(
        fabric.session,
        make_assignment("a.base", "s0", "root", "net.gold", pf::AssignmentKind::Inherited)));
    PF_CHECK(ask(fabric, "s3", "root").outcome == pf::Outcome::Inherited);
    PF_REQUIRE_FAILS(
        fabric.runtime.define_subject(fabric.session, make_subject("s4", {"s3"})),
        pf::StatusCode::LimitExceeded);
}

PF_TEST(contract_state, every_accepted_scope_can_be_queried) {
    pf::Limits limits;
    limits.max_scope_depth = 3;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-scope-depth", limits));
    PF_REQUIRE_OK(
        fabric.runtime.define_scope(fabric.session, make_scope("root.b", scope_id("root"))));
    PF_REQUIRE_OK(
        fabric.runtime.define_scope(fabric.session, make_scope("root.b.c", scope_id("root.b"))));
    PF_CHECK(ask(fabric, "tenant.a", "root.b.c").outcome == pf::Outcome::Unknown);
    PF_REQUIRE_FAILS(
        fabric.runtime.define_scope(fabric.session, make_scope("root.b.c.d", scope_id("root.b.c"))),
        pf::StatusCode::LimitExceeded);
}

PF_TEST(contract_state, a_redefined_scope_cannot_push_its_descendants_over_the_depth) {
    pf::Limits limits;
    limits.max_scope_depth = 3;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-scope-descendants", limits));
    pf::FabricRuntime& runtime = fabric.runtime;
    PF_REQUIRE_OK(runtime.define_scope(fabric.session, make_scope("root.b", scope_id("root"))));
    PF_REQUIRE_OK(runtime.define_scope(fabric.session, make_scope("root.b.c", scope_id("root.b"))));
    PF_REQUIRE_OK(runtime.define_scope(fabric.session, make_scope("above")));
    PF_REQUIRE_FAILS(
        runtime.define_scope(fabric.session, make_scope("root", scope_id("above"))),
        pf::StatusCode::LimitExceeded);
    PF_CHECK(ask(fabric, "tenant.a", "root.b.c").outcome == pf::Outcome::Unknown);
}

PF_TEST(contract_state, a_redefined_class_cannot_push_its_descendants_over_the_depth) {
    pf::Limits limits;
    limits.max_inheritance_depth = 2;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-class-descendants", limits));
    pf::FabricRuntime& runtime = fabric.runtime;
    PF_REQUIRE_OK(runtime.define_class(
        fabric.session,
        make_class("net.mid", 600, pf::ClassKind::Standard, {class_id("net.gold")})));
    PF_REQUIRE_OK(runtime.define_class(
        fabric.session,
        make_class("net.low", 610, pf::ClassKind::Standard, {class_id("net.mid")})));
    PF_REQUIRE_FAILS(
        runtime.define_class(fabric.session, make_class("net.gold", 900, pf::ClassKind::Standard,
                                                        {class_id("net.silver")})),
        pf::StatusCode::LimitExceeded);
}

PF_TEST(contract_state, a_redefined_subject_cannot_push_its_descendants_over_the_depth) {
    pf::Limits limits;
    limits.max_inheritance_depth = 2;
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-subject-descendants", limits));
    pf::FabricRuntime& runtime = fabric.runtime;
    PF_REQUIRE_OK(
        runtime.define_subject(fabric.session, make_subject("tenant.a.x", {"tenant.a"})));
    PF_REQUIRE_OK(
        runtime.define_subject(fabric.session, make_subject("tenant.a.x.y", {"tenant.a.x"})));
    PF_REQUIRE_FAILS(
        runtime.define_subject(fabric.session, make_subject("tenant.a", {"tenant.b"})),
        pf::StatusCode::LimitExceeded);
    // The same parents again are no new chain.
    PF_REQUIRE_OK(
        runtime.define_subject(fabric.session, make_subject("tenant.a.x", {"tenant.a"}, "x")));
}

PF_TEST(contract_state, a_cycle_through_a_wide_graph_is_found) {
    constexpr std::size_t kWidth = 16;
    pf::Limits limits;
    limits.max_classes = 49;  // three layers and the class on top of them
    limits.max_inheritance_depth = 4;
    Fabric fabric;
    PF_REQUIRE(open_fabric(fabric, "state-wide", limits, /*fsync=*/false));
    std::uint32_t rank = 0;
    const auto define = [&fabric, &rank](const std::string& name,
                                         const std::vector<pf::PriorityClassId>& parents) {
        ++rank;
        return fabric.runtime
            .define_class(fabric.session,
                          make_class(name, rank, pf::ClassKind::Standard, parents))
            .ok();
    };
    std::vector<pf::PriorityClassId> base;
    for (std::size_t i = 0; i < kWidth; ++i) {
        PF_REQUIRE(define("base." + std::to_string(i), {}));
        base.push_back(class_id("base." + std::to_string(i)));
    }
    // Only the first class of the middle layer reaches base.0.
    const std::vector<pf::PriorityClassId> others(base.begin() + 1, base.end());
    std::vector<pf::PriorityClassId> middle;
    for (std::size_t i = 0; i < kWidth; ++i) {
        PF_REQUIRE(define("middle." + std::to_string(i), i == 0 ? base : others));
        middle.push_back(class_id("middle." + std::to_string(i)));
    }
    std::vector<pf::PriorityClassId> upper;
    for (std::size_t i = 0; i < kWidth; ++i) {
        PF_REQUIRE(define("upper." + std::to_string(i), middle));
        upper.push_back(class_id("upper." + std::to_string(i)));
    }
    PF_REQUIRE(define("top", upper));
    PF_REQUIRE_FAILS(
        fabric.runtime.define_class(fabric.session, make_class("base.0", 1, pf::ClassKind::Standard,
                                                               {class_id("top")})),
        pf::StatusCode::CycleDetected);
}

PF_TEST(contract_state, a_republished_policy_binds_to_the_current_scope) {
    Fabric fabric;
    PF_REQUIRE(build(fabric, "state-policy"));
    pf::PolicyDef policy;
    policy.id = policy_id("policy.root");
    policy.scope = scope_id("root");
    auto first = fabric.runtime.define_policy(fabric.session, policy);
    PF_REQUIRE_OK(first);
    pf::PolicyScopeDef scope = make_scope("root");
    scope.description = "described";
    PF_REQUIRE_OK(fabric.runtime.define_scope(fabric.session, scope));

    auto second = fabric.runtime.define_policy(fabric.session, policy);
    PF_REQUIRE_OK(second);
    PF_CHECK_EQ(second.value().value, first.value().value);
    auto stored = fabric.runtime.policy_definition(policy_id("policy.root"));
    PF_REQUIRE_OK(stored);
    PF_CHECK_EQ(stored.value().scope_generation.value, std::uint64_t{2});
    PF_CHECK(fabric.runtime.integrity_report().ok);
}
