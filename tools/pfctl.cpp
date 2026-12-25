// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// pfctl: the operator's command line over a fabric state directory. It speaks the public
// runtime API, never the durable format, so it cannot bypass a single validation.

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <initializer_list>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "priority_fabric/runtime.hpp"
#include "priority_fabric/text.hpp"
#include "priority_fabric/version.hpp"

namespace {

const char* kPublisherId = "pfctl.publisher";

void usage() {
    std::cout <<
        "usage: pfctl [--state DIR] [--shared] COMMAND [options]\n"
        "\n"
        "  --state DIR              state directory (default: ./pf-state)\n"
        "  --shared                 do not take the exclusive state directory lock; only use\n"
        "                           this for read-only commands against a live node\n"
        "\n"
        "commands:\n"
        "  init\n"
        "  class define --id ID --precedence N [--kind standard|tenant|system|emergency]\n"
        "               [--inherits A,B] [--description TEXT] [--privileged]\n"
        "  class list\n"
        "  scope define --id ID [--parent P] [--conflict deny|higher-precedence|assignment-id-order]\n"
        "               [--unknown-default CLASS] [--no-override] [--description TEXT]\n"
        "  scope list\n"
        "  policy define --id ID --scope S [--class C]... [--conflict MODE]\n"
        "                [--unknown-default CLASS] [--allow-unattributed] [--description TEXT]\n"
        "  policy list\n"
        "  subject define --id ID [--parent P]... [--description TEXT]\n"
        "  subject list\n"
        "  assign --id A --subject U --scope S --class C [--kind K] [--displaces CLASS]\n"
        "         [--policy P] [--note TEXT]\n"
        "  retire --id A [--reason TEXT]\n"
        "  query --subject U --scope S [--json] [--strict] [--as-of-epoch N] [--steps N]\n"
        "  verify\n"
        "  checkpoint\n"
        "  audit [--limit N]\n"
        "  stats\n"
        "  fence --publisher P --boot HEX [--reason TEXT]\n"
        "  advance-epoch [--reason TEXT]\n"
        "  version\n";
}

struct Options {
    std::vector<std::string> positional;
    std::vector<std::string> classes;
    std::vector<std::string> parents;
    /// Every option as it was given, to refuse what a command would not use.
    std::vector<std::string> given;
    std::string state = "pf-state";
    std::string id;
    std::string scope;
    std::string cls;
    std::string subject;
    std::string kind;
    std::string conflict;
    std::string unknown_default;
    std::string description;
    std::string note;
    std::string reason;
    std::string policy;
    std::string displaces;
    std::string publisher;
    std::string boot;
    std::string precedence;
    std::string limit;
    std::string as_of_epoch;
    std::string steps;
    std::vector<std::string> inherits;
    bool privileged = false;
    bool no_override = false;
    bool allow_unattributed = false;
    bool json = false;
    bool strict = false;
    bool shared = false;
};

bool parse(int argc, char** argv, Options& options) {
    for (int i = 1; i < argc; ++i) {
        const std::string flag(argv[i]);
        const auto value = [&](std::string& out) {
            if (i + 1 >= argc) {
                std::cerr << "pfctl: " << flag << " needs a value\n";
                return false;
            }
            out = argv[++i];
            return true;
        };
        const auto list = [&](std::vector<std::string>& out) {
            std::string raw;
            if (!value(raw)) {
                return false;
            }
            for (auto& part : pf::split(raw, ',')) {
                if (!part.empty()) {
                    out.push_back(part);
                }
            }
            return true;
        };
        if (!flag.empty() && flag[0] == '-') {
            const bool repeatable =
                flag == "--class" || flag == "--parent" || flag == "--inherits";
            if (!repeatable && std::find(options.given.begin(), options.given.end(), flag) !=
                                   options.given.end()) {
                std::cerr << "pfctl: " << flag << " is given twice\n";
                return false;
            }
            options.given.push_back(flag);
        }
        if (flag == "--help" || flag == "-h") {
            usage();
            std::exit(0);
        } else if (flag == "--state") {
            if (!value(options.state)) return false;
        } else if (flag == "--shared") {
            options.shared = true;
        } else if (flag == "--json") {
            options.json = true;
        } else if (flag == "--strict") {
            options.strict = true;
        } else if (flag == "--privileged") {
            options.privileged = true;
        } else if (flag == "--no-override") {
            options.no_override = true;
        } else if (flag == "--allow-unattributed") {
            options.allow_unattributed = true;
        } else if (flag == "--id") {
            if (!value(options.id)) return false;
        } else if (flag == "--parent") {
            std::string parent;
            if (!value(parent)) return false;
            options.parents.push_back(parent);
        } else if (flag == "--inherits") {
            if (!list(options.inherits)) return false;
        } else if (flag == "--scope") {
            if (!value(options.scope)) return false;
        } else if (flag == "--class") {
            if (!value(options.cls)) return false;
            options.classes.push_back(options.cls);
        } else if (flag == "--subject") {
            if (!value(options.subject)) return false;
        } else if (flag == "--kind") {
            if (!value(options.kind)) return false;
        } else if (flag == "--conflict") {
            if (!value(options.conflict)) return false;
        } else if (flag == "--unknown-default") {
            if (!value(options.unknown_default)) return false;
        } else if (flag == "--description") {
            if (!value(options.description)) return false;
        } else if (flag == "--note") {
            if (!value(options.note)) return false;
        } else if (flag == "--reason") {
            if (!value(options.reason)) return false;
        } else if (flag == "--policy") {
            if (!value(options.policy)) return false;
        } else if (flag == "--displaces") {
            if (!value(options.displaces)) return false;
        } else if (flag == "--publisher") {
            if (!value(options.publisher)) return false;
        } else if (flag == "--boot") {
            if (!value(options.boot)) return false;
        } else if (flag == "--precedence") {
            if (!value(options.precedence)) return false;
        } else if (flag == "--limit") {
            if (!value(options.limit)) return false;
        } else if (flag == "--as-of-epoch") {
            if (!value(options.as_of_epoch)) return false;
        } else if (flag == "--steps") {
            if (!value(options.steps)) return false;
        } else if (!flag.empty() && flag[0] == '-') {
            std::cerr << "pfctl: unknown option " << flag << "\n";
            return false;
        } else {
            options.positional.push_back(flag);
        }
    }
    return true;
}

/// A whole decimal number. "1x", "-1", an empty text and anything too large are refused.
std::optional<std::uint64_t> to_number(const std::string& text) {
    const char* const end = text.data() + text.size();
    std::uint64_t value = 0;
    const auto parsed = std::from_chars(text.data(), end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
        return std::nullopt;
    }
    return value;
}

int fail(const std::string& what) {
    std::cerr << "pfctl: " << what << "\n";
    return 1;
}

/// The command line tool is one logical publisher. Its boot id is derived from the state
/// directory so that consecutive invocations resume the same incarnation instead of fencing
/// everything the previous invocation published. "state", "./state" and "state/" are one
/// directory and therefore one incarnation.
pf::BootId cli_boot(const std::filesystem::path& state) {
    std::error_code ec;
    auto absolute = std::filesystem::absolute(state, ec);
    if (ec) {
        absolute = state;
    }
    absolute = absolute.lexically_normal();
    if (!absolute.has_filename() && absolute.has_parent_path() && absolute.has_relative_path()) {
        absolute = absolute.parent_path();
    }
    return pf::BootId::from_seed("pfctl/" + absolute.string());
}

/// What a command does with the state directory.
enum class Access {
    Read,   ///< looks at it, leaves it as it is
    Query,  ///< asks a question; what this tool published counts again
    Write   ///< changes it, creates it when missing
};

/// Opens the state directory. \p problem says why that failed.
bool open_runtime(const Options& options, Access access, pf::FabricRuntime& runtime,
                  pf::Session& session, std::string& problem) {
    pf::FabricRuntime::Options runtime_options;
    runtime_options.state_dir = options.state;
    runtime_options.create_if_missing = access == Access::Write;
    runtime_options.exclusive_lock = !options.shared;
    auto opened = pf::FabricRuntime::open(runtime_options);
    if (!opened.ok()) {
        problem = "cannot open the fabric state at '" + options.state +
                  "': " + opened.status().to_string();
        return false;
    }
    runtime = std::move(opened.value());

    const auto publisher = pf::PublisherId::parse(kPublisherId, runtime.limits()).value();
    const pf::BootId boot = cli_boot(options.state);
    if (access != Access::Write) {
        // Asking for authority is a write. A command that only looks does without it, and so
        // does every command that shares the directory with a live node. A question asks for it
        // when this tool has published before, because its evidence counts only then.
        if (access == Access::Query && !options.shared &&
            runtime.authority_state(publisher, boot).ok()) {
            auto granted = runtime.grant_authority(publisher, boot);
            const pf::StatusCode code = granted.status().code();
            if (granted.ok()) {
                session = granted.value();
            } else if (code != pf::StatusCode::Degraded && code != pf::StatusCode::Fenced) {
                // The answer itself says so when the store is damaged or this tool is fenced.
                problem = "no authority over the fabric state at '" + options.state +
                          "': " + granted.status().to_string();
                return false;
            }
        }
        return true;
    }
    auto granted = runtime.grant_authority(publisher, boot);
    if (!granted.ok()) {
        problem = "no authority over the fabric state at '" + options.state +
                  "': " + granted.status().to_string();
        return false;
    }
    session = granted.value();
    return true;
}

/// The options a command uses. False for a command that does not exist.
bool options_of(const std::string& group, const std::string& action,
                std::vector<std::string_view>& allowed) {
    const auto uses = [&allowed](std::initializer_list<std::string_view> names) {
        allowed.assign(names);
        return true;
    };
    if (group == "class" || group == "scope" || group == "policy" || group == "subject") {
        if (action == "list") {
            return uses({});
        }
        if (action != "define") {
            return false;
        }
        if (group == "class") {
            return uses({"--id", "--precedence", "--kind", "--inherits", "--description",
                         "--privileged"});
        }
        if (group == "scope") {
            return uses({"--id", "--parent", "--conflict", "--unknown-default", "--no-override",
                         "--description"});
        }
        if (group == "policy") {
            return uses({"--id", "--scope", "--class", "--conflict", "--unknown-default",
                         "--allow-unattributed", "--description"});
        }
        return uses({"--id", "--parent", "--inherits", "--description"});
    }
    if (!action.empty()) {
        return false;
    }
    if (group == "assign") {
        return uses({"--id", "--subject", "--scope", "--class", "--kind", "--displaces",
                     "--policy", "--note"});
    }
    if (group == "retire") {
        return uses({"--id", "--reason"});
    }
    if (group == "query") {
        return uses({"--subject", "--scope", "--json", "--strict", "--as-of-epoch", "--steps"});
    }
    if (group == "audit") {
        return uses({"--limit"});
    }
    if (group == "fence") {
        return uses({"--publisher", "--boot", "--reason"});
    }
    if (group == "advance-epoch") {
        return uses({"--reason"});
    }
    if (group == "init" || group == "verify" || group == "checkpoint" || group == "stats" ||
        group == "version") {
        return uses({});
    }
    return false;
}

/// Refuses a command line before anything is opened, so that a mistake never leaves a trace
/// in the state directory.
bool check_command(const Options& options, const std::string& group, const std::string& action,
                   std::string& problem) {
    std::vector<std::string_view> allowed;
    if (!options_of(group, action, allowed)) {
        problem = "unknown command '" + group + (action.empty() ? "" : " " + action) + "'";
        return false;
    }
    if (options.positional.size() > 2) {
        problem = "unexpected word '" + options.positional[2] + "'";
        return false;
    }
    for (const auto& flag : options.given) {
        if (flag != "--state" && flag != "--shared" &&
            std::find(allowed.begin(), allowed.end(), flag) == allowed.end()) {
            problem = "option " + flag + " does not apply to '" + group +
                      (action.empty() ? "" : " " + action) + "'";
            return false;
        }
    }
    if ((group == "assign" && options.classes.size() > 1) ||
        (group == "scope" && options.parents.size() > 1)) {
        problem = "'" + group + "' takes one " + (group == "assign" ? "--class" : "--parent");
        return false;
    }
    struct Bound {
        std::string_view flag;
        const std::string& text;
        std::uint64_t highest;
    };
    const Bound bounds[] = {
        {"--precedence", options.precedence, pf::PrecedenceRank::kMaxRank},
        {"--limit", options.limit, pf::compiled_limits_ceiling().max_audit_return},
        {"--as-of-epoch", options.as_of_epoch, 18446744073709551615ull},
        {"--steps", options.steps, 4294967295u},
    };
    for (const auto& bound : bounds) {
        if (std::find(options.given.begin(), options.given.end(), bound.flag) ==
            options.given.end()) {
            continue;
        }
        const auto number = to_number(bound.text);
        if (!number.has_value() || *number > bound.highest) {
            problem = std::string(bound.flag) + " takes a number from 0 to " +
                      std::to_string(bound.highest) + ", not '" + bound.text + "'";
            return false;
        }
    }
    return true;
}

void print_class(const pf::PriorityClassDef& definition) {
    std::cout << definition.id.str() << " precedence=" << definition.precedence.value
              << " kind=" << pf::to_string(definition.kind)
              << " generation=" << definition.generation.value;
    if (definition.privileged) {
        std::cout << " privileged";
    }
    if (!definition.inherits_from.empty()) {
        std::cout << " inherits=";
        for (std::size_t i = 0; i < definition.inherits_from.size(); ++i) {
            if (i != 0) {
                std::cout << ",";
            }
            std::cout << definition.inherits_from[i].str();
        }
    }
    if (!definition.description.empty()) {
        std::cout << " description=\"" << definition.description << "\"";
    }
    std::cout << "\n";
}

void print_scope(const pf::PolicyScopeDef& definition) {
    std::cout << definition.id.str() << " generation=" << definition.generation.value
              << " parent=" << (definition.parent.has_value() ? definition.parent->str() : "-")
              << " conflict=" << pf::to_string(definition.conflict_resolution)
              << " unknown-default="
              << (definition.unknown_default.has_value() ? definition.unknown_default->str() : "-")
              << " allow-override=" << (definition.allow_override ? "yes" : "no") << "\n";
}

void print_policy(const pf::PolicyDef& definition) {
    std::cout << definition.id.str() << " generation=" << definition.generation.value
              << " scope=" << definition.scope.str()
              << " scope-generation=" << definition.scope_generation.value
              << " require-policy=" << (definition.require_policy_for_assignment ? "yes" : "no")
              << " classes=";
    for (std::size_t i = 0; i < definition.visible_classes.size(); ++i) {
        if (i != 0) {
            std::cout << ",";
        }
        std::cout << definition.visible_classes[i].str();
    }
    if (definition.visible_classes.empty()) {
        std::cout << "-";
    }
    std::cout << "\n";
}

void print_subject(const pf::SubjectDef& definition) {
    std::cout << definition.id.str() << " generation=" << definition.generation.value
              << " inherits=";
    if (definition.inherits_from.empty()) {
        std::cout << "-";
    }
    for (std::size_t i = 0; i < definition.inherits_from.size(); ++i) {
        if (i != 0) {
            std::cout << ",";
        }
        std::cout << definition.inherits_from[i].str();
    }
    std::cout << "\n";
}

int usage_error(const std::string& what) {
    std::cerr << "pfctl: " << what << "\n";
    return 2;
}

int run(const Options& options) {
    if (options.positional.empty()) {
        usage();
        return 2;
    }

    const std::string& group = options.positional[0];
    const std::string action = options.positional.size() > 1 ? options.positional[1] : std::string();

    std::string problem;
    if (!check_command(options, group, action, problem)) {
        return usage_error(problem);
    }
    if (group == "version") {
        std::cout << "pfctl " << pf::version_string() << " (format "
                  << pf::format_version() << ")\n";
        return 0;
    }
    const bool reads = group == "query" || group == "verify" || group == "audit" ||
                       group == "stats" || action == "list";
    if (options.shared && !reads) {
        return usage_error("--shared is only for commands that read; '" + group +
                           "' would write into the store of a live node");
    }
    // The texts are checked against the bounds every store of this build has, before the
    // directory is touched.
    const pf::Limits limits{};
    pf::FabricRuntime runtime;
    pf::Session session;
    const auto open = [&](Access access) {
        return open_runtime(options, access, runtime, session, problem);
    };

    if (group == "init") {
        if (!open(Access::Write)) {
            return fail(problem);
        }
        std::cout << "state=" << runtime.state_dir().string()
                  << " epoch=" << runtime.epoch().value
                  << " generation=" << runtime.state_generation().value
                  << " health=" << pf::to_string(runtime.health()) << "\n";
        return 0;
    }

    if (group == "class") {
        if (action == "list") {
            if (!open(Access::Read)) {
                return fail(problem);
            }
            for (const auto& definition : runtime.list_classes()) {
                print_class(definition);
            }
            return 0;
        }
        auto precedence = to_number(options.precedence);
        if (!precedence.has_value()) {
            return fail("--precedence must be a number in [0, " +
                        std::to_string(pf::PrecedenceRank::kMaxRank) + "]");
        }
        pf::PriorityClassDef definition;
        auto id = pf::PriorityClassId::parse(options.id, limits);
        if (!id.ok()) {
            return fail(id.status().to_string());
        }
        definition.id = id.value();
        definition.precedence = pf::PrecedenceRank::make(static_cast<std::uint32_t>(*precedence));
        if (!options.kind.empty() && !pf::parse_class_kind(options.kind, definition.kind)) {
            return fail("unknown class kind '" + options.kind + "'");
        }
        for (const auto& parent : options.inherits) {
            auto parsed = pf::PriorityClassId::parse(parent, limits);
            if (!parsed.ok()) {
                return fail(parsed.status().to_string());
            }
            definition.inherits_from.push_back(parsed.value());
        }
        definition.description = options.description;
        definition.privileged = options.privileged;
        if (!open(Access::Write)) {
            return fail(problem);
        }
        auto result = runtime.define_class(session, definition);
        if (!result.ok()) {
            return fail(result.status().to_string());
        }
        std::cout << "class=" << definition.id.str() << " generation=" << result.value().value
                  << " state-generation=" << runtime.state_generation().value << "\n";
        return 0;
    }

    if (group == "scope") {
        if (action == "list") {
            if (!open(Access::Read)) {
                return fail(problem);
            }
            for (const auto& definition : runtime.list_scopes()) {
                print_scope(definition);
            }
            return 0;
        }
        pf::PolicyScopeDef definition;
        auto id = pf::PolicyScopeId::parse(options.id, limits);
        if (!id.ok()) {
            return fail(id.status().to_string());
        }
        definition.id = id.value();
        if (!options.parents.empty()) {
            auto parsed = pf::PolicyScopeId::parse(options.parents.front(), limits);
            if (!parsed.ok()) {
                return fail(parsed.status().to_string());
            }
            definition.parent = parsed.value();
        }
        if (!options.conflict.empty() &&
            !pf::parse_conflict_resolution(options.conflict, definition.conflict_resolution)) {
            return fail("unknown conflict mode '" + options.conflict + "'");
        }
        if (!options.unknown_default.empty()) {
            auto parsed = pf::PriorityClassId::parse(options.unknown_default, limits);
            if (!parsed.ok()) {
                return fail(parsed.status().to_string());
            }
            definition.unknown_default = parsed.value();
        }
        definition.allow_override = !options.no_override;
        definition.description = options.description;
        if (!open(Access::Write)) {
            return fail(problem);
        }
        auto result = runtime.define_scope(session, definition);
        if (!result.ok()) {
            return fail(result.status().to_string());
        }
        std::cout << "scope=" << definition.id.str() << " generation=" << result.value().value
                  << " state-generation=" << runtime.state_generation().value << "\n";
        return 0;
    }

    if (group == "policy") {
        if (action == "list") {
            if (!open(Access::Read)) {
                return fail(problem);
            }
            for (const auto& definition : runtime.list_policies()) {
                print_policy(definition);
            }
            return 0;
        }
        pf::PolicyDef definition;
        auto id = pf::PolicyId::parse(options.id, limits);
        if (!id.ok()) {
            return fail(id.status().to_string());
        }
        definition.id = id.value();
        auto scope = pf::PolicyScopeId::parse(options.scope, limits);
        if (!scope.ok()) {
            return fail(scope.status().to_string());
        }
        definition.scope = scope.value();
        for (const auto& cls : options.classes) {
            auto parsed = pf::PriorityClassId::parse(cls, limits);
            if (!parsed.ok()) {
                return fail(parsed.status().to_string());
            }
            definition.visible_classes.push_back(parsed.value());
        }
        if (!options.conflict.empty()) {
            pf::ConflictResolution mode = pf::ConflictResolution::Deny;
            if (!pf::parse_conflict_resolution(options.conflict, mode)) {
                return fail("unknown conflict mode '" + options.conflict + "'");
            }
            definition.conflict_resolution = mode;
        }
        if (!options.unknown_default.empty()) {
            auto parsed = pf::PriorityClassId::parse(options.unknown_default, limits);
            if (!parsed.ok()) {
                return fail(parsed.status().to_string());
            }
            definition.unknown_default = parsed.value();
        }
        definition.require_policy_for_assignment = !options.allow_unattributed;
        definition.description = options.description;
        if (!open(Access::Write)) {
            return fail(problem);
        }
        auto result = runtime.define_policy(session, definition);
        if (!result.ok()) {
            return fail(result.status().to_string());
        }
        std::cout << "policy=" << definition.id.str() << " generation=" << result.value().value
                  << " state-generation=" << runtime.state_generation().value << "\n";
        return 0;
    }

    if (group == "subject") {
        if (action == "list") {
            if (!open(Access::Read)) {
                return fail(problem);
            }
            for (const auto& definition : runtime.list_subjects()) {
                print_subject(definition);
            }
            return 0;
        }
        pf::SubjectDef definition;
        auto id = pf::SubjectId::parse(options.id, limits);
        if (!id.ok()) {
            return fail(id.status().to_string());
        }
        definition.id = id.value();
        for (const auto& parent : options.parents) {
            auto parsed = pf::SubjectId::parse(parent, limits);
            if (!parsed.ok()) {
                return fail(parsed.status().to_string());
            }
            definition.inherits_from.push_back(parsed.value());
        }
        for (const auto& parent : options.inherits) {
            auto parsed = pf::SubjectId::parse(parent, limits);
            if (!parsed.ok()) {
                return fail(parsed.status().to_string());
            }
            definition.inherits_from.push_back(parsed.value());
        }
        definition.description = options.description;
        if (!open(Access::Write)) {
            return fail(problem);
        }
        auto result = runtime.define_subject(session, definition);
        if (!result.ok()) {
            return fail(result.status().to_string());
        }
        std::cout << "subject=" << definition.id.str() << " generation=" << result.value().value
                  << " state-generation=" << runtime.state_generation().value << "\n";
        return 0;
    }

    if (group == "assign") {
        pf::PriorityAssignment assignment;
        auto id = pf::PriorityAssignmentId::parse(options.id, limits);
        if (!id.ok()) {
            return fail(id.status().to_string());
        }
        assignment.id = id.value();
        auto subject = pf::SubjectId::parse(options.subject, limits);
        if (!subject.ok()) {
            return fail(subject.status().to_string());
        }
        assignment.subject = subject.value();
        auto scope = pf::PolicyScopeId::parse(options.scope, limits);
        if (!scope.ok()) {
            return fail(scope.status().to_string());
        }
        assignment.scope = scope.value();
        auto cls = pf::PriorityClassId::parse(options.cls, limits);
        if (!cls.ok()) {
            return fail(cls.status().to_string());
        }
        assignment.cls = cls.value();
        if (!options.kind.empty() && !pf::parse_assignment_kind(options.kind, assignment.kind)) {
            return fail("unknown assignment kind '" + options.kind + "'");
        }
        if (!options.displaces.empty()) {
            auto parsed = pf::PriorityClassId::parse(options.displaces, limits);
            if (!parsed.ok()) {
                return fail(parsed.status().to_string());
            }
            assignment.displaces = parsed.value();
        }
        if (!options.policy.empty()) {
            auto parsed = pf::PolicyId::parse(options.policy, limits);
            if (!parsed.ok()) {
                return fail(parsed.status().to_string());
            }
            assignment.policy = parsed.value();
        }
        assignment.note = options.note;
        if (!open(Access::Write)) {
            return fail(problem);
        }
        auto result = runtime.assign(session, assignment);
        if (!result.ok()) {
            return fail(result.status().to_string());
        }
        std::cout << "assignment=" << assignment.id.str()
                  << " generation=" << result.value().value
                  << " state-generation=" << runtime.state_generation().value << "\n";
        return 0;
    }

    if (group == "retire") {
        auto id = pf::PriorityAssignmentId::parse(options.id, limits);
        if (!id.ok()) {
            return fail(id.status().to_string());
        }
        if (!open(Access::Write)) {
            return fail(problem);
        }
        auto result = runtime.retire_assignment(session, id.value(), options.reason);
        if (!result.ok()) {
            return fail(result.status().to_string());
        }
        std::cout << "assignment=" << id.value().str() << " retired generation="
                  << result.value().value << "\n";
        return 0;
    }

    if (group == "query") {
        pf::PriorityQuery query;
        auto subject = pf::SubjectId::parse(options.subject, limits);
        if (!subject.ok()) {
            return fail(subject.status().to_string());
        }
        query.subject = subject.value();
        auto scope = pf::PolicyScopeId::parse(options.scope, limits);
        if (!scope.ok()) {
            return fail(scope.status().to_string());
        }
        query.scope = scope.value();
        query.strict_conflicts = options.strict;
        if (auto number = to_number(options.as_of_epoch); number.has_value()) {
            query.as_of_epoch = pf::FabricEpoch{*number};
        }
        if (auto number = to_number(options.steps); number.has_value()) {
            query.max_explanation_steps = static_cast<std::uint32_t>(*number);
        }
        if (!open(Access::Query)) {
            return fail(problem);
        }
        const pf::PriorityDecision decision = runtime.evaluate(query);
        if (options.json) {
            std::cout << decision.to_json() << "\n";
        } else {
            std::cout << decision.to_text();
        }
        return decision.outcome == pf::Outcome::Rejected ? 3 : 0;
    }

    if (group == "verify") {
        if (!open(Access::Read)) {
            return fail(problem);
        }
        const pf::IntegrityReport report = runtime.integrity_report();
        std::cout << "ok=" << (report.ok ? "true" : "false")
                  << " health=" << pf::to_string(report.health)
                  << " records_scanned=" << report.records_scanned
                  << " records_applied=" << report.records_applied
                  << " records_rejected=" << report.records_rejected
                  << " unfinished_attempts=" << report.unfinished_attempts
                  << " trailing_bytes_discarded=" << report.trailing_bytes_discarded
                  << " state-generation=" << report.state_generation.value
                  << " epoch=" << report.epoch.value << " digest=" << report.state_digest.hex()
                  << "\n";
        if (!report.detail.empty()) {
            std::cout << "detail=" << report.detail << "\n";
        }
        return report.ok ? 0 : 4;
    }

    if (group == "checkpoint") {
        if (!open(Access::Write)) {
            return fail(problem);
        }
        auto result = runtime.checkpoint();
        if (!result.ok()) {
            return fail(result.status().to_string());
        }
        std::cout << "checkpoint generation=" << result.value().value
                  << " durable-bytes=" << runtime.state_stats().durable_bytes << "\n";
        return 0;
    }

    if (group == "audit") {
        std::uint32_t limit = 50;
        if (auto number = to_number(options.limit); number.has_value()) {
            limit = static_cast<std::uint32_t>(*number);
        }
        if (!open(Access::Read)) {
            return fail(problem);
        }
        for (const auto& entry : runtime.audit(limit)) {
            std::cout << entry.sequence << " " << entry.op << " "
                      << pf::to_string(entry.result) << " publisher="
                      << entry.provenance.publisher.str()
                      << " boot=" << entry.provenance.boot.hex()
                      << " epoch=" << entry.provenance.epoch.value
                      << " generation=" << entry.state_generation.value;
            if (!entry.detail.empty()) {
                std::cout << " detail=\"" << entry.detail << "\"";
            }
            std::cout << "\n";
        }
        return 0;
    }

    if (group == "stats") {
        if (!open(Access::Read)) {
            return fail(problem);
        }
        const pf::StateStats state = runtime.state_stats();
        const pf::FabricStats stats = runtime.stats();
        std::cout << "classes=" << state.classes << " scopes=" << state.scopes
                  << " policies=" << state.policies << " subjects=" << state.subjects
                  << " assignments=" << state.assignments
                  << " retired=" << state.retired_assignments
                  << " publishers=" << state.publishers
                  << " fenced-boots=" << state.fenced_boots
                  << " audit-entries=" << state.audit_entries
                  << " durable-bytes=" << state.durable_bytes
                  << " journal-records=" << state.journal_records
                  << " epoch=" << state.epoch.value
                  << " generation=" << state.state_generation.value << "\n";
        // The counters below count what *this process* did, not what the store contains.
        std::cout << "process.evaluations=" << stats.evaluations << " assigned="
                  << stats.evaluations_assigned << " inherited=" << stats.evaluations_inherited
                  << " overridden=" << stats.evaluations_overridden
                  << " conflict=" << stats.evaluations_conflict
                  << " unknown=" << stats.evaluations_unknown
                  << " stale=" << stats.evaluations_stale << " fenced=" << stats.evaluations_fenced
                  << " rejected=" << stats.evaluations_rejected
                  << " mutations-accepted=" << stats.mutations_accepted
                  << " mutations-rejected=" << stats.mutations_rejected
                  << " noops=" << stats.idempotent_noops
                  << " durable-commits=" << stats.durable_commits
                  << " recoveries=" << stats.recoveries
                  << " epoch-advances=" << stats.epoch_advances
                  << " fences=" << stats.fences_issued
                  << " grants=" << stats.authorities_granted << "\n";
        return 0;
    }

    if (group == "fence") {
        auto publisher = pf::PublisherId::parse(options.publisher, limits);
        if (!publisher.ok()) {
            return fail(publisher.status().to_string());
        }
        auto boot = pf::BootId::parse_hex(options.boot);
        if (!boot.ok()) {
            return fail(boot.status().to_string());
        }
        if (!open(Access::Write)) {
            return fail(problem);
        }
        auto result = runtime.fence(session, publisher.value(), boot.value(), options.reason);
        if (!result.ok()) {
            return fail(result.status().to_string());
        }
        std::cout << "fenced publisher=" << publisher.value().str()
                  << " boot=" << boot.value().hex() << "\n";
        return 0;
    }

    if (group == "advance-epoch") {
        if (!open(Access::Write)) {
            return fail(problem);
        }
        auto result = runtime.advance_epoch(session, options.reason);
        if (!result.ok()) {
            return fail(result.status().to_string());
        }
        std::cout << "epoch=" << result.value().value << "\n";
        return 0;
    }

    return fail("unknown command '" + group + "'");
}

}  // namespace

int main(int argc, char** argv) {
    Options options;
    if (!parse(argc, argv, options)) {
        usage();
        return 2;
    }
    const int code = run(options);
    std::cout.flush();
    if (!std::cout) {
        std::cerr << "pfctl: the output could not be written\n";
        return code == 0 ? 1 : code;
    }
    return code;
}
