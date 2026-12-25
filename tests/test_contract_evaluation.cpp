// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Documented promises about evaluation, decisions, identifiers and text, one case each.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "framework.hpp"
#include "priority_fabric/model_codec.hpp"
#include "priority_fabric/text.hpp"
#include "support.hpp"

using namespace pftest;

namespace {

pf::PriorityDecision ask(Fabric& fabric, std::string_view subject, std::string_view scope,
                         std::uint32_t steps = 32) {
    pf::PriorityQuery query;
    query.subject = subject_id(subject);
    query.scope = scope_id(scope);
    query.max_explanation_steps = steps;
    return fabric.runtime.evaluate(query);
}

bool publish(Fabric& fabric, std::string_view id, std::string_view subject, std::string_view scope,
             std::string_view cls, pf::AssignmentKind kind = pf::AssignmentKind::Explicit,
             std::optional<pf::PriorityClassId> displaces = std::nullopt,
             std::optional<pf::PolicyId> policy = std::nullopt) {
    pf::PriorityAssignment assignment = make_assignment(id, subject, scope, cls, kind);
    assignment.displaces = std::move(displaces);
    assignment.policy = std::move(policy);
    return fabric.runtime.assign(fabric.session, assignment).ok();
}

/// Four classes, the scope chain root <- region <- region.eu, a parent and a child subject.
bool build_world(Fabric& fabric, std::string_view label, const pf::Limits& limits = pf::Limits{}) {
    if (!open_fabric(fabric, label, limits)) {
        return false;
    }
    const std::pair<const char*, std::uint32_t> classes[] = {
        {"net.realtime", 1000}, {"net.gold", 900}, {"net.silver", 500}, {"net.bronze", 100}};
    for (const auto& entry : classes) {
        if (!fabric.runtime.define_class(fabric.session, make_class(entry.first, entry.second))
                 .ok()) {
            return false;
        }
    }
    return fabric.runtime.define_scope(fabric.session, make_scope("root")).ok() &&
           fabric.runtime.define_scope(fabric.session, make_scope("region", scope_id("root")))
               .ok() &&
           fabric.runtime.define_scope(fabric.session, make_scope("region.eu", scope_id("region")))
               .ok() &&
           fabric.runtime.define_subject(fabric.session, make_subject("tenant.acme")).ok() &&
           fabric.runtime
               .define_subject(fabric.session, make_subject("tenant.acme.web", {"tenant.acme"}))
               .ok();
}

/// Redefines the root scope with new content, which moves its generation.
bool move_root(Fabric& fabric) {
    pf::PolicyScopeDef changed = make_scope("root");
    changed.description = "changed";
    return fabric.runtime.define_scope(fabric.session, changed).ok();
}

pf::PolicyDef root_policy(std::string_view id) {
    pf::PolicyDef policy;
    policy.id = policy_id(id);
    policy.scope = scope_id("root");
    policy.require_policy_for_assignment = false;
    return policy;
}

bool reopen(Fabric& fabric) {
    if (!fabric.runtime.close().ok()) {
        return false;
    }
    pf::FabricRuntime::Options options;
    options.state_dir = fabric.directory.path() / "state";
    auto opened = pf::FabricRuntime::open(options);
    if (!opened.ok()) {
        return false;
    }
    fabric.runtime = std::move(opened.value());
    return true;
}

bool names(const pf::PriorityDecision& decision, std::string_view assignment,
           std::string_view code) {
    for (const auto& note : decision.rejected_evidence) {
        if (note.assignment == assignment_id(assignment) && note.reason_code == code) {
            return true;
        }
    }
    return false;
}

}  // namespace

// ---- the evidence budget ----------------------------------------------------------------

PF_TEST(contract_evaluation, retired_evidence_does_not_hide_a_valid_assignment) {
    pf::Limits limits;
    limits.max_query_steps = 4;
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-retired", limits));
    for (int i = 0; i < 6; ++i) {
        const std::string id = "a.old." + std::to_string(i);
        PF_REQUIRE(publish(fabric, id, "tenant.acme", "root", "net.bronze"));
        PF_REQUIRE_OK(fabric.runtime.retire_assignment(fabric.session, assignment_id(id), "moved"));
    }
    PF_REQUIRE(publish(fabric, "z.current", "tenant.acme", "root", "net.gold"));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "root");
    PF_CHECK(decision.outcome == pf::Outcome::Assigned);
    PF_CHECK(decision.authoritative);
    PF_CHECK(decision.cls == class_id("net.gold"));
    // The list of refused evidence stays bounded and says that it was cut.
    PF_REQUIRE(decision.rejected_evidence.size() == 4);
    PF_CHECK_EQ(decision.rejected_evidence.front().reason_code, std::string("assignment_retired"));
    PF_CHECK_EQ(decision.rejected_evidence.back().reason_code,
                std::string("evidence_scan_budget_exhausted"));
}

PF_TEST(contract_evaluation, a_contradiction_beyond_the_budget_is_not_resolved_silently) {
    pf::Limits limits;
    limits.max_query_steps = 2;
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-budget", limits));
    PF_REQUIRE(publish(fabric, "a.one", "tenant.acme", "root", "net.gold"));
    PF_REQUIRE(publish(fabric, "a.two", "tenant.acme", "root", "net.gold"));
    PF_CHECK(ask(fabric, "tenant.acme", "root").outcome == pf::Outcome::Assigned);
    PF_REQUIRE(publish(fabric, "a.zzz", "tenant.acme", "root", "net.silver"));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "root");
    PF_CHECK(!decision.authoritative);
    PF_CHECK(!decision.cls.valid());
    PF_CHECK(decision.outcome == pf::Outcome::Rejected);
    PF_CHECK_EQ(decision.reason_code, std::string("evidence_scan_budget_exhausted"));
}

PF_TEST(contract_evaluation, assignments_in_unrelated_scopes_do_not_use_up_the_budget) {
    pf::Limits limits;
    limits.max_query_steps = 2;
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-unrelated", limits));
    for (int i = 0; i < 4; ++i) {
        const std::string scope = "other." + std::to_string(i);
        PF_REQUIRE_OK(fabric.runtime.define_scope(fabric.session, make_scope(scope)));
        PF_REQUIRE(publish(fabric, "a." + std::to_string(i), "tenant.acme", scope, "net.bronze"));
    }
    PF_REQUIRE(publish(fabric, "z.root", "tenant.acme", "root", "net.gold"));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "root");
    PF_CHECK(decision.outcome == pf::Outcome::Assigned);
    PF_CHECK(decision.cls == class_id("net.gold"));
    PF_CHECK(decision.rejected_evidence.empty());
}

// ---- exceptions -------------------------------------------------------------------------

PF_TEST(contract_evaluation, an_exception_that_does_not_apply_leaves_inheritance_intact) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-exception-inherit"));
    PF_REQUIRE(publish(fabric, "a.parent", "tenant.acme", "root", "net.silver",
                       pf::AssignmentKind::Inherited));
    PF_CHECK(ask(fabric, "tenant.acme.web", "region").outcome == pf::Outcome::Inherited);
    PF_REQUIRE(publish(fabric, "a.exception", "tenant.acme.web", "region", "net.gold",
                       pf::AssignmentKind::Exception, class_id("net.bronze")));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme.web", "region");
    PF_CHECK(decision.outcome == pf::Outcome::Inherited);
    PF_CHECK(decision.authoritative);
    PF_CHECK(decision.cls == class_id("net.silver"));
    PF_CHECK(names(decision, "a.exception", "exception_target_mismatch"));
}

PF_TEST(contract_evaluation, an_exception_needs_a_target_that_itself_applies) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-exception-chain"));
    PF_REQUIRE(publish(fabric, "a.base", "tenant.acme", "root", "net.silver"));
    // Nothing offers bronze, so this one does not apply and offers gold to nobody.
    PF_REQUIRE(publish(fabric, "a.middle", "tenant.acme", "region", "net.gold",
                       pf::AssignmentKind::Exception, class_id("net.bronze")));
    PF_REQUIRE(publish(fabric, "a.narrow", "tenant.acme", "region.eu", "net.realtime",
                       pf::AssignmentKind::Exception, class_id("net.gold")));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "region.eu");
    PF_CHECK(decision.outcome == pf::Outcome::Assigned);
    PF_CHECK(decision.cls == class_id("net.silver"));
    PF_CHECK(names(decision, "a.middle", "exception_target_mismatch"));
    PF_CHECK(names(decision, "a.narrow", "exception_target_mismatch"));
}

// ---- non-overridable scopes ----------------------------------------------------------------

PF_TEST(contract_evaluation, a_narrow_scope_cannot_declare_itself_past_a_non_overridable_one) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-immune"));
    PF_REQUIRE_OK(fabric.runtime.define_scope(
        fabric.session, make_scope("root", std::nullopt, pf::ConflictResolution::Deny,
                                   std::nullopt, /*allow_override=*/false)));
    PF_REQUIRE_OK(fabric.runtime.define_scope(
        fabric.session, make_scope("region.eu", scope_id("region"), pf::ConflictResolution::Deny,
                                   std::nullopt, /*allow_override=*/false)));
    PF_REQUIRE(publish(fabric, "a.datacenter", "tenant.acme", "root", "net.silver"));
    PF_REQUIRE(publish(fabric, "a.tenant", "tenant.acme", "region.eu", "net.realtime"));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "region.eu");
    PF_CHECK(decision.outcome == pf::Outcome::Overridden);
    PF_CHECK(decision.cls == class_id("net.silver"));
    PF_REQUIRE(decision.superseded.size() == 1);
    PF_CHECK(decision.superseded.front().assignment == assignment_id("a.tenant"));
}

PF_TEST(contract_evaluation, a_non_overridable_decision_names_its_cause) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-cause"));
    PF_REQUIRE_OK(fabric.runtime.define_scope(
        fabric.session, make_scope("root", std::nullopt, pf::ConflictResolution::Deny,
                                   std::nullopt, /*allow_override=*/false)));
    PF_REQUIRE(publish(fabric, "a.broad", "tenant.acme", "root", "net.silver"));
    PF_REQUIRE(publish(fabric, "a.narrow", "tenant.acme", "region", "net.gold"));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "region");
    PF_CHECK(decision.cls == class_id("net.silver"));
    PF_CHECK_EQ(decision.reason_code, std::string("non_overridable_scope"));
    PF_CHECK_EQ(decision.resolution, std::string("non_overridable_scope"));
    PF_CHECK(decision.reason.find("broader evidence") == std::string::npos);
}

// ---- policies bound to a superseded scope generation -----------------------------------------

PF_TEST(contract_evaluation, a_policy_of_a_superseded_scope_supplies_no_default) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-stale-default"));
    pf::PolicyDef policy = root_policy("policy.default");
    policy.unknown_default = class_id("net.bronze");
    PF_REQUIRE_OK(fabric.runtime.define_policy(fabric.session, policy));
    PF_CHECK(ask(fabric, "tenant.acme", "root").outcome == pf::Outcome::Assigned);
    PF_REQUIRE(move_root(fabric));
    const pf::PriorityDecision stale = ask(fabric, "tenant.acme", "root");
    PF_CHECK(stale.outcome == pf::Outcome::Unknown);
    PF_CHECK(!stale.authoritative);
    PF_CHECK(!stale.cls.valid());
    PF_CHECK_EQ(stale.reason_code, std::string("default_class_unavailable"));
    // Publishing the same policy again binds it to the scope as it is now, durably.
    PF_REQUIRE_OK(fabric.runtime.define_policy(fabric.session, policy));
    PF_CHECK(ask(fabric, "tenant.acme", "root").cls == class_id("net.bronze"));
    PF_CHECK(fabric.runtime.integrity_report().ok);
    PF_REQUIRE(reopen(fabric));
    PF_CHECK(ask(fabric, "tenant.acme", "root").cls == class_id("net.bronze"));
}

PF_TEST(contract_evaluation, a_policy_of_a_superseded_scope_resolves_no_conflict) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-stale-conflict"));
    pf::PolicyDef policy = root_policy("policy.conflicts");
    policy.conflict_resolution = pf::ConflictResolution::HigherPrecedence;
    PF_REQUIRE_OK(fabric.runtime.define_policy(fabric.session, policy));
    PF_REQUIRE(move_root(fabric));
    PF_REQUIRE(publish(fabric, "a.one", "tenant.acme", "root", "net.gold"));
    PF_REQUIRE(publish(fabric, "a.two", "tenant.acme", "root", "net.silver"));
    const pf::PriorityDecision stale = ask(fabric, "tenant.acme", "root");
    PF_CHECK(stale.outcome == pf::Outcome::Conflict);
    PF_CHECK(!stale.authoritative);
    PF_CHECK(!stale.cls.valid());
    PF_REQUIRE_OK(fabric.runtime.define_policy(fabric.session, policy));
    const pf::PriorityDecision resolved = ask(fabric, "tenant.acme", "root");
    PF_CHECK(resolved.outcome == pf::Outcome::Conflict);
    PF_CHECK(resolved.authoritative);
    PF_CHECK(resolved.cls == class_id("net.gold"));
}

PF_TEST(contract_evaluation, a_policy_of_a_superseded_scope_authorizes_no_assignment) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-stale-policy"));
    const pf::PolicyDef policy = root_policy("policy.traffic");
    PF_REQUIRE_OK(fabric.runtime.define_policy(fabric.session, policy));
    PF_REQUIRE(publish(fabric, "a.region", "tenant.acme", "region", "net.gold",
                       pf::AssignmentKind::Explicit, std::nullopt, policy.id));
    PF_CHECK(ask(fabric, "tenant.acme", "region").outcome == pf::Outcome::Assigned);
    PF_REQUIRE(move_root(fabric));
    const pf::PriorityDecision stale = ask(fabric, "tenant.acme", "region");
    PF_CHECK(stale.outcome == pf::Outcome::Stale);
    PF_CHECK(!stale.authoritative);
    PF_CHECK(names(stale, "a.region", "scope_generation_stale"));
    // The content of the policy did not change, so its generation and the evidence survive.
    auto again = fabric.runtime.define_policy(fabric.session, policy);
    PF_REQUIRE_OK(again);
    PF_CHECK_EQ(again.value().value, std::uint64_t{1});
    PF_CHECK(ask(fabric, "tenant.acme", "region").outcome == pf::Outcome::Assigned);
}

// ---- one identifier, one meaning ---------------------------------------------------------------

PF_TEST(contract_evaluation, a_reassigned_identifier_leaves_its_former_subject) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-former"));
    PF_REQUIRE_OK(fabric.runtime.define_subject(fabric.session, make_subject("tenant.other")));
    PF_REQUIRE(publish(fabric, "a.moved", "tenant.acme", "root", "net.gold"));
    PF_REQUIRE(publish(fabric, "a.moved", "tenant.other", "root", "net.gold"));
    const pf::PriorityDecision former = ask(fabric, "tenant.acme", "root");
    PF_CHECK(former.outcome == pf::Outcome::Unknown);
    PF_CHECK(!former.authoritative);
    PF_CHECK(ask(fabric, "tenant.other", "root").outcome == pf::Outcome::Assigned);
}

PF_TEST(contract_evaluation, a_republished_assignment_is_one_piece_of_evidence) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-once"));
    PF_REQUIRE(publish(fabric, "a.base", "tenant.acme", "root", "net.gold"));
    PF_REQUIRE(publish(fabric, "a.base", "tenant.acme", "root", "net.silver"));
    PF_REQUIRE(publish(fabric, "a.base", "tenant.acme", "root", "net.bronze"));
    PF_REQUIRE(publish(fabric, "a.narrow", "tenant.acme", "region", "net.gold"));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "region");
    PF_CHECK(decision.outcome == pf::Outcome::Overridden);
    PF_CHECK_EQ(decision.superseded.size(), std::size_t{1});
}

// ---- decisions that travel -----------------------------------------------------------------------

PF_TEST(contract_evaluation, a_conflict_resolved_by_a_long_policy_name_can_be_decoded) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-long-policy"));
    pf::PolicyDef policy = root_policy("policy." + std::string(121, 'p'));
    PF_REQUIRE(policy.id.valid());
    policy.conflict_resolution = pf::ConflictResolution::AssignmentIdOrder;
    PF_REQUIRE_OK(fabric.runtime.define_policy(fabric.session, policy));
    PF_REQUIRE(publish(fabric, "a.one", "tenant.acme", "root", "net.gold"));
    PF_REQUIRE(publish(fabric, "a.two", "tenant.acme", "root", "net.silver"));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "root");
    PF_CHECK(decision.authoritative);
    auto decoded = pf::decode_decision(pf::encode_decision(decision), pf::Limits{});
    PF_REQUIRE_OK(decoded);
    PF_CHECK_EQ(decoded.value().to_json(), decision.to_json());
}

PF_TEST(contract_evaluation, every_text_of_a_decision_keeps_the_configured_bound) {
    pf::Limits limits;
    limits.max_description_length = 48;
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-text-bound", limits));
    PF_REQUIRE(publish(fabric, "a.gone", "tenant.acme", "root", "net.bronze"));
    PF_REQUIRE_OK(fabric.runtime.retire_assignment(fabric.session, assignment_id("a.gone"),
                                                   "the tenant left the datacenter"));
    PF_REQUIRE(publish(fabric, "a.one", "tenant.acme", "root", "net.gold"));
    PF_REQUIRE(publish(fabric, "a.two", "tenant.acme", "root", "net.silver"));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "root");
    PF_CHECK(decision.outcome == pf::Outcome::Conflict);
    PF_CHECK(decision.reason.size() <= 48);
    for (const auto& step : decision.chain) {
        PF_CHECK(step.detail.size() <= 48);
    }
    PF_REQUIRE_OK(pf::decode_decision(pf::encode_decision(decision), limits));
}

PF_TEST(contract_evaluation, an_explanation_never_exceeds_a_bound_of_one_step) {
    Fabric fabric;
    PF_REQUIRE(build_world(fabric, "contract-one-step"));
    PF_REQUIRE(publish(fabric, "a.gold", "tenant.acme", "root", "net.gold"));
    const pf::PriorityDecision decision = ask(fabric, "tenant.acme", "root", 1);
    PF_CHECK(decision.authoritative);
    PF_REQUIRE(decision.chain.size() == 1);
    PF_CHECK_EQ(decision.chain.front().code, std::string("truncated"));
}

// ---- identifiers and text -------------------------------------------------------------------------

PF_TEST(contract_evaluation, whitespace_around_an_identifier_is_trimmed) {
    const pf::Limits limits;
    auto lines = pf::canonicalize_id("\t net.gold\r\n", limits);
    PF_REQUIRE_OK(lines);
    PF_CHECK_EQ(lines.value().value, std::string("net.gold"));
    PF_REQUIRE_FAILS(pf::canonicalize_id("net\n.gold", limits), pf::StatusCode::MalformedId);
    PF_REQUIRE_FAILS(pf::canonicalize_id("\t\r\n", limits), pf::StatusCode::MalformedId);
    PF_REQUIRE_FAILS(pf::PriorityClassId::from_canonical("net.gold\n", limits),
                     pf::StatusCode::MalformedId);
}

PF_TEST(contract_evaluation, text_with_terminal_controls_or_broken_encodings_is_refused) {
    PF_CHECK(pf::is_printable_text("caf\xC3\xA9 \xE2\x82\xAC \xED\x9F\xBF \xF0\x9F\x9A\x80"));
    PF_CHECK(!pf::is_printable_text("\xC2\x9B" "31m"));      // U+009B, a one-character CSI
    PF_CHECK(!pf::is_printable_text("a\xE0\x80\x80"));       // NUL in an overlong form
    PF_CHECK(!pf::is_printable_text("a\xF0\x80\x80\x9B"));   // ESC in an overlong form
    PF_CHECK(!pf::is_printable_text("a\xED\xA0\x80"));       // a surrogate
    PF_CHECK(!pf::is_printable_text("a\xF4\x90\x80\x80"));   // above U+10FFFF
}
