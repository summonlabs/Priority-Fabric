// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include "store.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <map>
#include <system_error>
#include <thread>
#include <utility>

#include "fsutil.hpp"
#include "priority_fabric/checked.hpp"
#include "priority_fabric/codec.hpp"
#include "priority_fabric/durability.hpp"
#include "priority_fabric/model_codec.hpp"
#include "priority_fabric/text.hpp"
#include "priority_fabric/version.hpp"

namespace pf::detail {
namespace {

/// Journal segment rollover threshold. Bounds the size of any single durable file and of a
/// single recovery scan.
constexpr std::uint64_t kSegmentRollBytes = 64ull * 1024ull * 1024ull;

/// Fixed snapshot header: magic, format, payload length, payload digest.
constexpr std::size_t kSnapshotHeaderBytes = 4 + 2 + 4 + Digest::kSize;

void append_le(std::string& buffer, std::uint64_t value, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i) {
        buffer.push_back(static_cast<char>((value >> (8 * i)) & 0xFFu));
    }
}

std::uint64_t read_le(const std::uint8_t* data, std::size_t width) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < width; ++i) {
        value |= static_cast<std::uint64_t>(data[i]) << (8 * i);
    }
    return value;
}

std::string encode_commit_payload(std::uint64_t sequence, const Digest& digest) {
    std::string out;
    append_le(out, sequence, 8);
    out.append(reinterpret_cast<const char*>(digest.bytes.data()), digest.bytes.size());
    return out;
}

Result<std::pair<std::uint64_t, Digest>> decode_commit_payload(const std::string& payload) {
    if (payload.size() != 8 + Digest::kSize) {
        return make_error(StatusCode::Corrupt,
                          "commit record carries " + std::to_string(payload.size()) +
                              " bytes, expected " + std::to_string(8 + Digest::kSize));
    }
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(payload.data());
    const std::uint64_t sequence = read_le(bytes, 8);
    Digest digest;
    for (std::size_t i = 0; i < Digest::kSize; ++i) {
        digest.bytes[i] = bytes[8 + i];
    }
    return std::make_pair(sequence, digest);
}

/// Makes everything equal that recovery rewrites or leaves out by design: which incarnations
/// were live, and the refusals that only the running process remembers together with the audit
/// numbers they took. Fences are facts and stay.
void normalize_for_comparison(StateImage& live, StateImage& replayed) {
    const auto normalize = [](StateImage& image) {
        const auto forget_number = [](Provenance& provenance) { provenance.audit_sequence = 0; };
        for (auto& entry : image.classes) {
            forget_number(entry.second.provenance);
        }
        for (auto& entry : image.scopes) {
            forget_number(entry.second.provenance);
        }
        for (auto& entry : image.policies) {
            forget_number(entry.second.provenance);
        }
        for (auto& entry : image.subjects) {
            forget_number(entry.second.provenance);
        }
        for (auto& entry : image.assignments) {
            forget_number(entry.second.provenance);
            forget_number(entry.second.retired_by);
        }
        for (auto& entry : image.authority) {
            forget_number(entry.second.provenance);
            if (entry.second.state != AuthorityState::Fenced) {
                entry.second.state = AuthorityState::Expired;
            }
        }
        image.audit.erase(std::remove_if(image.audit.begin(), image.audit.end(),
                                         [](const AuditEntry& entry) {
                                             return entry.result != StatusCode::Ok;
                                         }),
                          image.audit.end());
        for (auto& entry : image.audit) {
            entry.sequence = 0;
            forget_number(entry.provenance);
        }
        image.next_audit_sequence = 0;
    };
    normalize(live);
    normalize(replayed);
    // The audit ring is bounded, and refusals push older entries out of it.
    const std::size_t common = std::min(live.audit.size(), replayed.audit.size());
    const auto keep_newest = [common](std::vector<AuditEntry>& audit) {
        audit.erase(audit.begin(),
                    audit.begin() + static_cast<std::ptrdiff_t>(audit.size() - common));
    };
    keep_newest(live.audit);
    keep_newest(replayed.audit);
}

}  // namespace

DurableStore::~DurableStore() {
    close_segment();
}

DurableStore::DurableStore(DurableStore&& other) noexcept
    : options_(std::move(other.options_)),
      key_(std::move(other.key_)),
      first_segment_(other.first_segment_),
      segment_index_(other.segment_index_),
      segment_bytes_(other.segment_bytes_),
      durable_bytes_(other.durable_bytes_),
      journal_records_(other.journal_records_),
      next_sequence_(other.next_sequence_),
      segment_fd_(other.segment_fd_),
      open_(other.open_),
      lock_(std::move(other.lock_)) {
    other.segment_fd_ = -1;
    other.open_ = false;
}

DurableStore& DurableStore::operator=(DurableStore&& other) noexcept {
    if (this != &other) {
        close_segment();
        options_ = std::move(other.options_);
        key_ = std::move(other.key_);
        first_segment_ = other.first_segment_;
        segment_index_ = other.segment_index_;
        segment_bytes_ = other.segment_bytes_;
        durable_bytes_ = other.durable_bytes_;
        journal_records_ = other.journal_records_;
        next_sequence_ = other.next_sequence_;
        segment_fd_ = other.segment_fd_;
        open_ = other.open_;
        lock_ = std::move(other.lock_);
        other.segment_fd_ = -1;
        other.open_ = false;
    }
    return *this;
}

// ---------------------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------------------

Result<DurableStore::Manifest> DurableStore::read_manifest(const Options& options,
                                                           const std::string& key) {
    const std::filesystem::path path = options.state_dir / DurableLayout::kManifestName;
    auto content = fsutil::read_all(path, 4096);
    if (!content.ok()) {
        return content.status();
    }
    const std::string& data = content.value();
    constexpr std::size_t kPayloadBytes = 4 + 2 + 8 + 8 + 8 + 4 + 1 + Digest::kSize + 8;
    const std::size_t expected = kPayloadBytes + 4 + DurableLayout::kRecordMacBytes;
    if (data.size() != expected) {
        return make_error(StatusCode::Corrupt, "manifest has " + std::to_string(data.size()) +
                                                   " bytes, expected " +
                                                   std::to_string(expected));
    }
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(data.data());
    if (read_le(bytes, 4) != DurableLayout::kManifestMagic) {
        return make_error(StatusCode::Corrupt, "manifest has a wrong magic value");
    }
    if (read_le(bytes + 4, 2) != PRIORITY_FABRIC_FORMAT_VERSION) {
        return make_error(StatusCode::Unsupported,
                          "manifest was written by format version " +
                              std::to_string(read_le(bytes + 4, 2)));
    }
    const std::uint32_t declared_crc =
        static_cast<std::uint32_t>(read_le(bytes + kPayloadBytes, 4));
    if (declared_crc != crc32c(data.data(), kPayloadBytes)) {
        return make_error(StatusCode::IntegrityFailure, "manifest failed its checksum");
    }
    const std::string expected_mac =
        record_mac(key, std::string_view(data.data(), kPayloadBytes),
                   std::string_view(data.data() + kPayloadBytes, 4));
    if (!constant_time_equal(
            bytes + kPayloadBytes + 4,
            reinterpret_cast<const std::uint8_t*>(expected_mac.data()),
            DurableLayout::kRecordMacBytes)) {
        return make_error(StatusCode::IntegrityFailure,
                          "manifest failed authentication; it was altered or belongs to another "
                          "store");
    }

    Manifest manifest;
    manifest.epoch = FabricEpoch{read_le(bytes + 6, 8)};
    manifest.state_generation = Generation{read_le(bytes + 14, 8)};
    manifest.last_sequence = read_le(bytes + 22, 8);
    manifest.first_segment = static_cast<std::uint32_t>(read_le(bytes + 30, 4));
    const std::uint8_t snapshot_present = static_cast<std::uint8_t>(read_le(bytes + 34, 1));
    if (snapshot_present > 1) {
        return make_error(StatusCode::Corrupt, "manifest carries an invalid snapshot flag");
    }
    manifest.snapshot_present = snapshot_present == 1;
    for (std::size_t i = 0; i < Digest::kSize; ++i) {
        manifest.snapshot_digest.bytes[i] = bytes[35 + i];
    }
    manifest.snapshot_bytes = read_le(bytes + 35 + Digest::kSize, 8);
    return manifest;
}

VoidResult DurableStore::write_manifest(const Options& options, const std::string& key,
                                        const Manifest& manifest) {
    std::string payload;
    append_le(payload, DurableLayout::kManifestMagic, 4);
    append_le(payload, PRIORITY_FABRIC_FORMAT_VERSION, 2);
    append_le(payload, manifest.epoch.value, 8);
    append_le(payload, manifest.state_generation.value, 8);
    append_le(payload, manifest.last_sequence, 8);
    append_le(payload, manifest.first_segment, 4);
    append_le(payload, manifest.snapshot_present ? 1u : 0u, 1);
    payload.append(reinterpret_cast<const char*>(manifest.snapshot_digest.bytes.data()),
                   manifest.snapshot_digest.bytes.size());
    append_le(payload, manifest.snapshot_bytes, 8);

    std::string record = payload;
    append_le(record, crc32c(payload.data(), payload.size()), 4);
    record.append(record_mac(key, payload, std::string_view(record.data() + payload.size(), 4)));

    return fsutil::write_atomic(options.state_dir / DurableLayout::kManifestName, record,
                                options.fsync);
}

// ---------------------------------------------------------------------------------------
// Snapshot
// ---------------------------------------------------------------------------------------

VoidResult DurableStore::write_snapshot(const std::string& payload, const Digest& digest) {
    std::string file;
    file.reserve(kSnapshotHeaderBytes + payload.size() + 4 + DurableLayout::kRecordMacBytes);
    append_le(file, DurableLayout::kSnapshotMagic, 4);
    append_le(file, PRIORITY_FABRIC_FORMAT_VERSION, 2);
    append_le(file, payload.size(), 4);
    file.append(reinterpret_cast<const char*>(digest.bytes.data()), digest.bytes.size());
    file.append(payload);

    // The authentication tag covers the header and the payload together, so neither the
    // declared length nor the declared digest can be altered independently.
    const std::string header = file.substr(0, kSnapshotHeaderBytes);
    file.append(record_mac(key_, header, payload));

    return fsutil::write_atomic(options_.state_dir / DurableLayout::kSnapshotName, file,
                                options_.fsync);
}

Result<StateImage> DurableStore::read_snapshot(const Options& options, const std::string& key,
                                               const Manifest& manifest) {
    const std::filesystem::path path = options.state_dir / DurableLayout::kSnapshotName;
    // The growth bound applies to the payload; the envelope around it comes on top.
    auto content = fsutil::read_all(path, options.limits.max_state_bytes + kSnapshotHeaderBytes +
                                              DurableLayout::kRecordMacBytes);
    if (!content.ok()) {
        return content.status();
    }
    const std::string& data = content.value();
    if (data.size() < kSnapshotHeaderBytes + DurableLayout::kRecordMacBytes) {
        return make_error(StatusCode::Truncated, "snapshot is shorter than its fixed header");
    }
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(data.data());
    if (read_le(bytes, 4) != DurableLayout::kSnapshotMagic) {
        return make_error(StatusCode::Corrupt, "snapshot has a wrong magic value");
    }
    if (read_le(bytes + 4, 2) != PRIORITY_FABRIC_FORMAT_VERSION) {
        return make_error(StatusCode::Unsupported, "snapshot was written by format version " +
                                                       std::to_string(read_le(bytes + 4, 2)));
    }
    const std::uint64_t payload_length = read_le(bytes + 6, 4);
    const std::uint64_t expected = kSnapshotHeaderBytes + payload_length +
                                   DurableLayout::kRecordMacBytes;
    if (expected != data.size()) {
        return make_error(StatusCode::Truncated,
                          "snapshot declares " + std::to_string(payload_length) +
                              " payload bytes but the file holds " + std::to_string(data.size()));
    }
    if (payload_length > options.limits.max_state_bytes) {
        return make_error(StatusCode::LimitExceeded, "snapshot payload exceeds the growth bound");
    }
    Digest declared;
    for (std::size_t i = 0; i < Digest::kSize; ++i) {
        declared.bytes[i] = bytes[10 + i];
    }
    const std::string payload(data.data() + kSnapshotHeaderBytes,
                              static_cast<std::size_t>(payload_length));
    const Digest actual = Sha256::hash(payload);
    if (!(actual == declared)) {
        return make_error(StatusCode::IntegrityFailure,
                          "snapshot payload digest does not match the declared digest");
    }
    const std::string header(data.data(), kSnapshotHeaderBytes);
    const std::string expected_mac = record_mac(key, header, payload);
    if (!constant_time_equal(
            bytes + kSnapshotHeaderBytes + payload_length,
            reinterpret_cast<const std::uint8_t*>(expected_mac.data()),
            DurableLayout::kRecordMacBytes)) {
        return make_error(StatusCode::IntegrityFailure,
                          "snapshot failed authentication; it was altered or belongs to another "
                          "store");
    }
    auto image = decode_state(payload, options.limits);
    if (image.ok() && !(manifest.snapshot_digest == declared) &&
        image.value().last_sequence < manifest.last_sequence) {
        // A checkpoint replaces the snapshot first and the manifest afterwards. A snapshot that
        // is newer than the manifest is therefore a checkpoint that stopped between the two;
        // an older one does not belong to this manifest.
        return make_error(StatusCode::IntegrityFailure,
                          "snapshot does not match the digest recorded in the manifest");
    }
    return image;
}

// ---------------------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------------------

Result<DurableStore::Replay> DurableStore::replay(const Options& options, const std::string& key,
                                                  StateImage& image) {
    Replay outcome;
    IntegrityReport& report = outcome.report;
    image = StateImage{};
    image.limits = options.limits;

    auto loaded_manifest = read_manifest(options, key);
    if (!loaded_manifest.ok()) {
        return loaded_manifest.status();
    }
    const Manifest manifest = loaded_manifest.value();
    outcome.first_segment = manifest.first_segment;
    outcome.last_segment = manifest.first_segment;

    // Records up to this sequence are already part of the snapshot and are skipped. It is only
    // set when a checkpoint replaced the snapshot and stopped before it replaced the manifest.
    std::uint64_t covered = 0;
    if (manifest.snapshot_present) {
        auto snapshot = read_snapshot(options, key, manifest);
        if (!snapshot.ok()) {
            return snapshot.status();
        }
        image = std::move(snapshot.value());
        report.records_applied = 1;
        if (image.last_sequence > manifest.last_sequence) {
            covered = image.last_sequence;
        }
    }
    if (covered == 0) {
        image.epoch = manifest.epoch;
        image.generation = manifest.state_generation;
        image.last_sequence = manifest.last_sequence;
    }

    // Discover the segment files that belong to this store, in ascending order.
    auto listed = list_segments(options.state_dir);
    if (!listed.ok()) {
        return listed.status();
    }
    std::vector<std::uint32_t> segments;
    for (const std::uint32_t index : listed.value()) {
        if (index >= manifest.first_segment) {
            segments.push_back(index);
        }
    }
    // One segment more than the bound may exist: a checkpoint opens the next one before it
    // retires the others.
    if (segments.size() > static_cast<std::size_t>(options.limits.max_journal_segments) + 1u) {
        return make_error(StatusCode::LimitExceeded,
                          "state directory holds " + std::to_string(segments.size()) +
                              " journal segments, limit is " +
                              std::to_string(options.limits.max_journal_segments));
    }
    const auto degrade = [&report](std::string detail) {
        report.health = Health::Degraded;
        report.detail = std::move(detail);
    };
    // The manifest names the first segment and every later one follows it without a gap. Only
    // a checkpoint that stopped before it retired the older segments may lack the first one.
    if (segments.empty() && listed.value().empty()) {
        degrade("journal segment " + std::to_string(manifest.first_segment) +
                " named by the manifest is missing");
    }
    for (std::size_t index = 0; index < segments.size(); ++index) {
        if (segments[index] != manifest.first_segment + index) {
            degrade("journal segment " + std::to_string(manifest.first_segment + index) +
                    " is missing while segment " + std::to_string(segments[index]) + " exists");
            segments.clear();
        }
    }
    if (!segments.empty()) {
        outcome.last_segment = segments.back();
    }

    std::uint64_t expected_sequence = image.last_sequence + 1;
    std::map<std::uint64_t, std::string> pending;

    for (std::size_t index = 0; index < segments.size(); ++index) {
        const bool is_last = index + 1 == segments.size();
        const std::filesystem::path path =
            options.state_dir / DurableLayout::journal_segment_name(segments[index]);
        auto scan = scan_journal_segment(path, key, options.limits);
        if (!scan.ok()) {
            return scan.status();
        }
        JournalScanResult& result = scan.value();
        report.records_scanned += result.records_read;
        if (result.integrity_failures > 0) {
            report.records_rejected += result.integrity_failures;
            degrade(result.failure_detail);
        }
        for (const auto& record : result.records) {
            if (covered != 0 && record.sequence <= covered) {
                continue;
            }
            if (record.kind == RecordKind::Pending) {
                if (record.sequence < expected_sequence) {
                    report.records_rejected += 1;
                    degrade("journal repeats sequence " + std::to_string(record.sequence) +
                            ", which is already committed");
                    break;
                }
                // The number of an attempt that never committed is used again by the next
                // one; the commit record names the digest of the attempt it confirms.
                if (!pending.insert_or_assign(record.sequence, record.payload).second) {
                    report.unfinished_attempts += 1;
                }
                continue;
            }

            auto commit_payload = decode_commit_payload(record.payload);
            if (!commit_payload.ok()) {
                report.records_rejected += 1;
                degrade(commit_payload.status().message());
                break;
            }
            const std::uint64_t sequence = commit_payload.value().first;
            if (sequence != record.sequence) {
                report.records_rejected += 1;
                degrade("commit record for sequence " + std::to_string(record.sequence) +
                        " names sequence " + std::to_string(sequence));
                break;
            }
            const auto pending_it = pending.find(sequence);
            if (pending_it == pending.end()) {
                report.records_rejected += 1;
                degrade("commit record for sequence " + std::to_string(sequence) +
                        " has no matching pending record");
                break;
            }
            auto mutation = decode_mutation(pending_it->second, options.limits);
            if (!mutation.ok()) {
                report.records_rejected += 1;
                degrade(mutation.status().message());
                break;
            }
            if (sequence != expected_sequence) {
                report.records_rejected += 1;
                degrade("journal jumps from sequence " + std::to_string(expected_sequence - 1) +
                        " to " + std::to_string(sequence));
                break;
            }
            const std::string encoded = encode_mutation(mutation.value());
            const Digest encoded_digest = Sha256::hash(encoded);
            if (!(encoded_digest == commit_payload.value().second)) {
                report.records_rejected += 1;
                degrade("commit record digest does not match the pending payload for sequence " +
                        std::to_string(sequence));
                break;
            }
            auto applied = apply_mutation(image, mutation.value(), true);
            if (!applied.ok()) {
                report.records_rejected += 1;
                degrade("replaying sequence " + std::to_string(sequence) +
                        " failed: " + applied.status().message());
                break;
            }
            image.last_sequence = sequence;
            expected_sequence = sequence + 1;
            pending.erase(pending_it);
            report.records_applied += 1;
        }
        if (report.health == Health::Degraded) {
            break;
        }

        if (result.trailing_bytes > 0) {
            if (!is_last) {
                degrade("journal segment " + std::to_string(segments[index]) + " ends with " +
                        std::to_string(result.trailing_bytes) +
                        " unusable bytes while a later segment exists");
                break;
            }
            // The tail is an unfinished append. Only the owner of the store drops it: for any
            // other reader it may be a record the owner is writing at this moment.
            report.unfinished_attempts += 1;
            report.trailing_bytes_discarded += result.trailing_bytes;
        }
    }

    if (report.health == Health::Healthy && !pending.empty()) {
        report.unfinished_attempts += pending.size();
    }

    report.ok = report.health == Health::Healthy;
    report.state_generation = image.generation;
    report.epoch = image.epoch;
    report.state_digest = state_digest(image);
    if (report.detail.empty()) {
        report.detail = report.ok ? "durable state verified" : "durable state is degraded";
    }
    if (!report.ok) {
        image.health = Health::Degraded;
        image.health_detail = report.detail;
    }
    return outcome;
}

Result<DurableStore::Replay> DurableStore::replay_settled(const Options& options,
                                                          const std::string& key,
                                                          StateImage& image) {
    if (options.exclusive_lock) {
        return replay(options, key, image);
    }
    // Without the lock the owner may append a record or finish a checkpoint while the files are
    // being read. A view is only used when the manifest did not move underneath it; a failure
    // is only believed when it is still there after a bounded number of further attempts.
    const std::filesystem::path manifest_path = options.state_dir / DurableLayout::kManifestName;
    for (std::uint32_t attempt = 0;; ++attempt) {
        const auto before = fsutil::read_all(manifest_path, 4096);
        auto outcome = replay(options, key, image);
        const auto after = fsutil::read_all(manifest_path, 4096);
        const bool settled = before.ok() && after.ok() && before.value() == after.value();
        if (settled && outcome.ok() && outcome.value().report.ok) {
            return outcome;
        }
        if (attempt >= options.limits.max_reopen_attempts) {
            if (outcome.ok() && !settled) {
                return make_error(StatusCode::IoError,
                                  "the state directory kept changing while it was being read");
            }
            return outcome;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}

// ---------------------------------------------------------------------------------------
// Open
// ---------------------------------------------------------------------------------------

Result<DurableStore> DurableStore::open(const Options& options, StateImage& image,
                                        IntegrityReport& report) {
    if (!limits_within_compiled_ceiling(options.limits)) {
        return make_error(StatusCode::LimitExceeded,
                          "the requested limits exceed the compiled ceiling");
    }
    if (options.state_dir.empty()) {
        return make_error(StatusCode::InvalidArgument, "no state directory was given");
    }

    DurableStore store;
    store.options_ = options;

    // A store is only ever created by the opener that owns it.
    const bool may_create = options.create_if_missing && options.exclusive_lock;
    const std::string directory_text = fsutil::path_text(options.state_dir);
    const auto directory_exists = fsutil::probe(options.state_dir);
    if (!directory_exists.ok()) {
        return directory_exists.status();
    }
    if (!directory_exists.value()) {
        if (!may_create) {
            return make_error(StatusCode::NotFound,
                              "state directory '" + directory_text +
                                  "' does not exist and this open may not create it");
        }
        auto created = fsutil::ensure_directory(options.state_dir);
        if (!created.ok()) {
            return created.status();
        }
    } else {
        std::error_code ec;
        if (!std::filesystem::is_directory(options.state_dir, ec) || ec) {
            return make_error(StatusCode::InvalidArgument,
                              "'" + directory_text + "' is not a directory");
        }
    }

    // The lock is taken before anything is read or written, so two live writers can never
    // interleave on one state directory.
    if (options.exclusive_lock) {
        auto lock = fsutil::FileLock::acquire(options.state_dir / "lock.pfk");
        if (!lock.ok()) {
            return lock.status();
        }
        store.lock_ = std::move(lock.value());
    }

    const auto manifest_exists = fsutil::probe(options.state_dir / DurableLayout::kManifestName);
    if (!manifest_exists.ok()) {
        return manifest_exists.status();
    }
    if (!manifest_exists.value()) {
        if (!may_create) {
            return make_error(StatusCode::NotFound,
                              "state directory '" + directory_text +
                                  "' holds no fabric store and this open may not create one");
        }
        // The manifest is the only record of which snapshot and journal segments belong to the
        // store, so either of them without a manifest is a damaged store rather than an empty
        // one. The first segment is created before the manifest: empty, it records nothing.
        auto segments = list_segments(options.state_dir);
        if (!segments.ok()) {
            return segments.status();
        }
        for (const std::uint32_t index : segments.value()) {
            const std::string name = DurableLayout::journal_segment_name(index);
            const auto bytes = fsutil::file_size(options.state_dir / name);
            if (!bytes.ok()) {
                return bytes.status();
            }
            if (index != 0 || bytes.value() != 0) {
                return make_error(StatusCode::Corrupt,
                                  "state directory holds journal segment '" + name +
                                      "' but no manifest; refusing to guess which records are "
                                      "authoritative");
            }
        }
        const auto snapshot_exists =
            fsutil::probe(options.state_dir / DurableLayout::kSnapshotName);
        if (!snapshot_exists.ok()) {
            return snapshot_exists.status();
        }
        if (snapshot_exists.value()) {
            return make_error(StatusCode::Corrupt,
                              "state directory holds a snapshot but no manifest; refusing to "
                              "replace it with an empty store");
        }
        const auto key_exists = fsutil::probe(options.state_dir / DurableLayout::kKeyName);
        if (!key_exists.ok()) {
            return key_exists.status();
        }
        auto key = key_exists.value() ? read_store_key(options.state_dir)
                                      : create_store_key(options.state_dir);
        if (!key.ok()) {
            return key.status();
        }
        store.key_ = std::move(key.value());
        auto segment = store.start_segment(0);
        if (!segment.ok()) {
            return segment.status();
        }
        auto written = write_manifest(options, store.key_, Manifest{});
        if (!written.ok()) {
            return written.status();
        }
        image = StateImage{};
        image.limits = options.limits;
        report.ok = true;
        report.health = Health::Healthy;
        report.detail = "created a new fabric store";
        report.state_digest = state_digest(image);
        store.open_ = true;
        store.next_sequence_ = 1;
        store.recompute_durable_bytes();
        return store;
    }

    auto key = read_store_key(options.state_dir);
    if (!key.ok()) {
        return key.status();
    }
    store.key_ = std::move(key.value());

    auto replayed = replay_settled(options, store.key_, image);
    if (!replayed.ok()) {
        return replayed.status();
    }
    report = replayed.value().report;
    store.first_segment_ = replayed.value().first_segment;
    store.segment_index_ = replayed.value().last_segment;
    store.next_sequence_ = image.last_sequence + 1;

    // A degraded store is left exactly as it was found, and a reader without the lock never
    // touches the files of the store it reads.
    if (options.exclusive_lock && image.health == Health::Healthy) {
        const std::filesystem::path segment_path =
            options.state_dir / DurableLayout::journal_segment_name(store.segment_index_);
        if (report.trailing_bytes_discarded > 0) {
            // Drop the unfinished append, so that later records do not follow unusable bytes.
            const auto size = fsutil::file_size(segment_path);
            if (!size.ok()) {
                return size.status();
            }
            auto truncated = fsutil::truncate_file(
                segment_path,
                checked_sub(size.value(), report.trailing_bytes_discarded).value_or(0));
            if (!truncated.ok()) {
                return truncated.status();
            }
        }
        // Appending resumes in the last segment the manifest covers, never in an older one.
        auto segment = store.start_segment(store.segment_index_);
        if (!segment.ok()) {
            return segment.status();
        }
    }
    store.open_ = true;
    store.recompute_durable_bytes();
    return store;
}

Result<std::vector<std::uint32_t>> DurableStore::list_segments(
    const std::filesystem::path& directory) {
    std::vector<std::uint32_t> segments;
    std::error_code ec;
    std::filesystem::directory_iterator it(directory, ec);
    const std::filesystem::directory_iterator end;
    while (!ec && it != end) {
        std::uint32_t index = 0;
        if (DurableLayout::parse_journal_segment_name(
                fsutil::path_text(it->path().filename()), index)) {
            const auto status = it->status(ec);
            if (status.type() == std::filesystem::file_type::not_found) {
                ec.clear();  // retired by the owner since the directory was read
            } else if (ec) {
                break;
            } else if (std::filesystem::is_regular_file(status)) {
                segments.push_back(index);
            }
        }
        it.increment(ec);
    }
    if (ec) {
        return make_error(StatusCode::IoError,
                          "cannot enumerate the state directory: " + ec.message());
    }
    std::sort(segments.begin(), segments.end());
    return segments;
}

void DurableStore::recompute_durable_bytes() {
    auto measured = fsutil::directory_bytes(options_.state_dir, 4096);
    durable_bytes_ = measured.ok() ? measured.value().first : 0;
}

void DurableStore::close_segment() noexcept {
    if (segment_fd_ >= 0) {
        fsutil::File file(segment_fd_);
        segment_fd_ = -1;
        if (!options_.fsync) {
            // Records were not flushed one by one; what was written is flushed at the latest
            // when the file is released.
            fsutil::flush_quietly(file);
        }
    }
}

VoidResult DurableStore::start_segment(std::uint32_t index) {
    const std::filesystem::path path =
        options_.state_dir / DurableLayout::journal_segment_name(index);
    auto segment = fsutil::open_append(path);
    if (!segment.ok()) {
        return segment.status();
    }
    const auto bytes = fsutil::file_size(path);
    if (!bytes.ok()) {
        return bytes.status();
    }
    if (options_.fsync) {
        auto synced = fsutil::sync_directory(options_.state_dir);
        if (!synced.ok()) {
            return synced.status();
        }
    }
    close_segment();
    segment_fd_ = segment.value().release();
    segment_index_ = index;
    segment_bytes_ = bytes.value();
    return VoidResult{};
}

VoidResult DurableStore::roll_segment_if_needed() {
    const std::uint64_t live_segments =
        static_cast<std::uint64_t>(segment_index_ - first_segment_) + 1u;
    const bool full = segment_bytes_ >= kSegmentRollBytes;
    if (live_segments > options_.limits.max_journal_segments ||
        (full && live_segments == options_.limits.max_journal_segments)) {
        return make_error(StatusCode::LimitExceeded,
                          "journal has reached " + std::to_string(live_segments) +
                              " segments; run a checkpoint to compact the store");
    }
    return full ? start_next_segment() : VoidResult{};
}

VoidResult DurableStore::start_next_segment() {
    if (segment_index_ == std::numeric_limits<std::uint32_t>::max()) {
        return make_error(StatusCode::Overflow, "journal segment counter is exhausted");
    }
    return start_segment(segment_index_ + 1);
}

VoidResult DurableStore::append_record(const std::string& record) {
    if (segment_fd_ < 0) {
        return make_error(StatusCode::NotReady, "the journal segment is not open");
    }
    fsutil::File file(segment_fd_);
    auto written = fsutil::write_all(file, record.data(), record.size());
    if (written.ok() && options_.fsync) {
        written = fsutil::flush_to_platform(file);
    }
    (void)file.release();
    return written;
}

VoidResult DurableStore::commit(const Mutation& mutation, StateImage& live) {
    if (!open_) {
        return make_error(StatusCode::NotReady, "the store is not open");
    }
    if (!options_.exclusive_lock) {
        return make_error(StatusCode::NotReady,
                          "the store was opened without its lock and can only be read");
    }
    if (live.health != Health::Healthy) {
        return make_error(StatusCode::Degraded,
                          "the store is degraded (" + live.health_detail +
                              "); refusing to extend it until the state is repaired");
    }

    // validate
    auto validated = validate_mutation(live, mutation, false);
    if (!validated.ok()) {
        return validated.status();
    }

    // bind: a mutation without current authority must not leave a trace in the journal.
    if (!mutation.system) {
        auto authority = check_authority(live, mutation);
        if (!authority.ok()) {
            return authority.status();
        }
    }

    // plan
    Mutation planned = mutation;
    const bool idempotent = mutation_is_idempotent(live, mutation);
    planned.resulting_generation =
        idempotent ? live.generation : live.generation.next().value_or(Generation::unset());
    if (!planned.resulting_generation.is_set() ||
        !preview_entity_generation(live, mutation).is_set()) {
        return make_error(StatusCode::Overflow,
                          "the fabric state generation counter is exhausted");
    }

    // Only a retirement, a fence and an epoch change carry a reason the caller wrote; it is
    // refused when it is too long. The fabric's own wording is shortened to the bound instead.
    if (mutation.system || (mutation.op != MutationOp::RetireAssignment &&
                            mutation.op != MutationOp::FenceAuthority &&
                            mutation.op != MutationOp::AdvanceEpoch)) {
        planned.reason = bound_text(planned.reason, options_.limits.max_note_length);
    }

    const std::string payload = encode_mutation(planned);
    if (payload.size() > options_.limits.max_record_payload) {
        return make_error(StatusCode::LimitExceeded,
                          "mutation encodes to " + std::to_string(payload.size()) +
                              " bytes, the record limit is " +
                              std::to_string(options_.limits.max_record_payload));
    }
    // What recovery could not read back must not be accepted now.
    const auto readable = decode_mutation(payload, options_.limits);
    if (!readable.ok()) {
        return readable.status();
    }
    if (encode_mutation(readable.value()) != payload) {
        return make_error(StatusCode::InvalidArgument,
                          "the mutation has no canonical durable form");
    }

    // reserve
    const std::uint64_t record_bytes = journal_record_bytes(payload.size());
    const std::uint64_t commit_bytes = journal_record_bytes(8 + Digest::kSize);
    const std::uint64_t ceiling = std::numeric_limits<std::uint64_t>::max();
    const auto projected =
        checked_add(checked_add(durable_bytes_, record_bytes).value_or(ceiling), commit_bytes);
    if (!projected.has_value() || *projected > options_.limits.max_state_bytes) {
        return make_error(StatusCode::LimitExceeded,
                          "committing this mutation would grow the durable store beyond " +
                              std::to_string(options_.limits.max_state_bytes) +
                              " bytes; run a checkpoint");
    }
    auto rolled = roll_segment_if_needed();
    if (!rolled.ok()) {
        return rolled.status();
    }

    const std::uint64_t sequence = next_sequence_;

    // journal + commit
    auto written = append_record(
        encode_journal_record(RecordKind::Pending, sequence, payload, key_));
    if (written.ok()) {
        written = append_record(encode_journal_record(
            RecordKind::Commit, sequence, encode_commit_payload(sequence, Sha256::hash(payload)),
            key_));
    }
    if (!written.ok()) {
        // The attempt is refused, so nothing of it may stay behind: neither a torn record that
        // later ones would follow nor a commit marker that a restart would believe.
        auto restored = fsutil::truncate_file(
            options_.state_dir / DurableLayout::journal_segment_name(segment_index_),
            segment_bytes_);
        if (!restored.ok()) {
            live.health = Health::Degraded;
            live.health_detail = "a failed append could not be taken back: " +
                                 restored.status().message();
        }
        return written.status();
    }
    segment_bytes_ += record_bytes + commit_bytes;
    durable_bytes_ += record_bytes + commit_bytes;
    journal_records_ += 2;
    ++next_sequence_;

    // perform + verify: only what is durable becomes visible in memory.
    auto applied = apply_mutation(live, planned, false);
    if (!applied.ok() || live.generation.value != planned.resulting_generation.value) {
        live.health = Health::Degraded;
        live.health_detail = "the live image does not follow the journal at sequence " +
                             std::to_string(sequence);
        return make_error(StatusCode::Internal, live.health_detail);
    }
    live.last_sequence = sequence;
    return VoidResult{};
}

Result<Generation> DurableStore::checkpoint(const StateImage& image) {
    if (!open_) {
        return make_error(StatusCode::NotReady, "the store is not open");
    }
    if (!options_.exclusive_lock) {
        return make_error(StatusCode::NotReady,
                          "the store was opened without its lock and can only be read");
    }
    if (image.health != Health::Healthy) {
        return make_error(StatusCode::Degraded,
                          "the store is degraded; refusing to snapshot degraded state");
    }
    const std::string payload = encode_state(image);
    if (payload.size() > options_.limits.max_state_bytes) {
        return make_error(StatusCode::LimitExceeded,
                          "state image is " + std::to_string(payload.size()) +
                              " bytes, the durable growth bound is " +
                              std::to_string(options_.limits.max_state_bytes));
    }
    // The snapshot replaces the journal it was built from, so it must be readable itself.
    const auto readable = decode_state(payload, options_.limits);
    if (!readable.ok()) {
        return readable.status();
    }

    // Later records go to a segment of their own from here on. It exists before the manifest
    // names it, and it continues the current journal when the checkpoint fails further on.
    if (segment_bytes_ != 0) {
        auto started = start_next_segment();
        if (!started.ok()) {
            return started.status();
        }
    }

    Manifest manifest;
    manifest.epoch = image.epoch;
    manifest.state_generation = image.generation;
    manifest.last_sequence = image.last_sequence;
    manifest.first_segment = segment_index_;
    manifest.snapshot_present = true;
    manifest.snapshot_digest = Sha256::hash(payload);
    auto written = write_snapshot(payload, manifest.snapshot_digest);
    if (!written.ok()) {
        return written.status();
    }
    manifest.snapshot_bytes = fsutil::file_size(options_.state_dir /
                                                DurableLayout::kSnapshotName)
                                  .value_or(0);
    auto manifest_written = write_manifest(options_, key_, manifest);
    if (!manifest_written.ok()) {
        return manifest_written.status();
    }
    first_segment_ = manifest.first_segment;

    // Retire the segments the new manifest no longer references. Best effort: a failure here
    // costs disk space, never correctness, because recovery only reads what the manifest
    // names.
    const auto segments = list_segments(options_.state_dir);
    if (segments.ok()) {
        for (const std::uint32_t index : segments.value()) {
            if (index < first_segment_) {
                (void)fsutil::remove_file(options_.state_dir /
                                          DurableLayout::journal_segment_name(index));
            }
        }
    }
    recompute_durable_bytes();
    return image.generation;
}

Result<IntegrityReport> DurableStore::verify(const StateImage& live) const {
    StateImage scratch;
    auto replayed = replay_settled(options_, key_, scratch);
    if (!replayed.ok()) {
        return replayed.status();
    }
    IntegrityReport report = replayed.value().report;
    // Recovery never restores publisher authority, so verification asks: "would recovering
    // from these bytes reproduce what I am serving, once both sides have been through the
    // same recovery normalization?" The durable history itself is compared unaltered by the
    // record checks above; only the digest comparison is normalized.
    if (report.health == Health::Healthy) {
        StateImage normalized_live = live;
        normalize_for_comparison(normalized_live, scratch);
        report.state_digest = state_digest(scratch);
        report.state_generation = scratch.generation;
        report.epoch = scratch.epoch;
        if (!options_.exclusive_lock && scratch.last_sequence > live.last_sequence) {
            // The owner went on writing. The records verify, but they no longer describe the
            // moment at which this reader opened the store.
            report.ok = true;
            report.detail = "durable state verified; its owner has extended it since it was "
                            "opened for reading";
        } else if (!(report.state_digest == state_digest(normalized_live))) {
            report.ok = false;
            report.health = Health::Degraded;
            report.detail = "the live image does not match a fresh replay of the durable store";
        } else if (report.state_generation != normalized_live.generation ||
                   !(report.epoch == normalized_live.epoch)) {
            report.ok = false;
            report.health = Health::Degraded;
            report.detail = "the live image generation or epoch does not match the durable store";
        } else {
            report.ok = true;
        }
    }
    if (!options_.fsync) {
        report.detail += "; durability is downgraded: records are not flushed to the platform";
    }
    return report;
}

}  // namespace pf::detail
