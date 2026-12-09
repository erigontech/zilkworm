// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "store_unwind.hpp"

#include <chrono>
#include <cstdio>
#include <filesystem>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/absence_filter.hpp>

namespace zilkworm::host {

int unwind_store(HostDb& db, uint64_t target, uint64_t slice) {
    if (slice == 0) slice = 1;
    // The absence filter's file follows the unwind (open_for_unwind): attached, unwind_to inserts what it restores.
    const auto absent_file = db.absent_filter_path();
    const auto absent = AbsenceFilter::open_for_unwind(db, absent_file, target);
    if (absent) db.set_absent_filter(absent);
    // Rolling back rather than re-importing. The undo journal carries the
    // flat rows and, since unit 17 §17.8, the superseded trie rows too, so a
    // database advanced past a known-good point can be returned to it in
    // seconds instead of hours.
    auto txn = db.begin_write();
    if (!txn) {
        std::fprintf(stderr, "cannot open a write transaction\n");
        return 1;
    }
    const auto before = db.get_meta(*txn).head;
    // Pre-flight, before any work: the journal must hold a record for every
    // block in (target, head]. Walk it down from the head while records
    // exist -- a gap ends it, the way DiffApi::journal_floor walks it -- so
    // a --retention above what the store actually kept (or a store that
    // never journalled, like a fresh import) reports where the journal
    // really ends here instead of "error 4" after the whole unwind had
    // already been applied in a transaction.
    if (target < before) {
        uint64_t floor = before;
        while (floor > target && db.has_undo(*txn, floor - 1)) --floor;
        if (floor > target + 1) {
            std::fprintf(stderr,
                         "the undo journal covers blocks %llu..%llu (%llu of the %llu blocks "
                         "needed); cannot unwind to %llu, deepest reachable is %llu\n",
                         static_cast<unsigned long long>(floor),
                         static_cast<unsigned long long>(before),
                         static_cast<unsigned long long>(before - floor + 1),
                         static_cast<unsigned long long>(before - target),
                         static_cast<unsigned long long>(target),
                         static_cast<unsigned long long>(floor - 1));
            return 1;
        }
    }
    // In committed slices: each slice is its own transaction, and its own
    // extent-WAL record, so no single record carries a whole deep unwind --
    // one batch of 1536 blocks was estimated at 3-6 GB, past the u32 length
    // its record header holds -- and a killed run loses one slice, not the
    // work. The pre-flight proved every record the slices will touch
    // exists; a slice that still fails leaves the store valid at the head
    // it started from, and re-running continues from there.
    uint64_t head = before;
    while (true) {
        const uint64_t slice_to =
            head > target ? (head - target > slice ? head - slice : target) : target;
        if (auto r = db.unwind_to(*txn, slice_to); !r) {
            std::fprintf(stderr, "unwind to %llu failed at head %llu: error %d (%s)\n",
                         static_cast<unsigned long long>(slice_to),
                         static_cast<unsigned long long>(head), static_cast<int>(r.error()),
                         to_string(r.error()));
            return 1;
        }
        if (auto r = txn->commit(); !r) {
            std::fprintf(stderr, "commit failed at head %llu\n", static_cast<unsigned long long>(head));
            return 1;
        }
        if (slice_to == target) break;
        head = slice_to;
        txn = db.begin_write();
        if (!txn) {
            std::fprintf(stderr, "cannot open a write transaction\n");
            return 1;
        }
    }
    auto rtxn = db.begin_read();
    if (!rtxn) {
        std::fprintf(stderr, "cannot open a read transaction\n");
        return 1;
    }
    const auto m = db.get_meta(*rtxn);
    std::printf("unwound %llu -> %llu\nstate_root %s\n",
                static_cast<unsigned long long>(before),
                static_cast<unsigned long long>(m.head),
                silkworm::to_hex(silkworm::ByteView{m.state_root.bytes, 32}).c_str());
    if (absent) {
        db.set_absent_filter(nullptr);
        if (absent->save(absent_file, m.head, m.head_hash)) {
            std::printf("absent filter retagged at %llu\n", static_cast<unsigned long long>(m.head));
        } else {
            std::error_code ec;
            std::filesystem::remove(absent_file, ec);
            std::fprintf(stderr, "absent filter: save failed, file removed\n");
        }
    }
    return 0;
}

// A partial file every kCheckpointSeconds: a kill keeps the progress.
int build_absent(HostDb& db) {
    const auto file = db.absent_filter_path();
    AbsenceFilter f{AbsenceFilter::Mode::kOn};
    db.set_absent_filter(nullptr);  // offline: nothing commits, no inserts to arm
    if (!f.load_and_replay(db, file) && !f.begin_build(db)) {
        std::fprintf(stderr, "absent filter: cannot read the table counts\n");
        return 1;
    }
    std::printf("{\"absent_build\":\"start\",\"state\":\"%s\",\"pct\":%u}\n",
                f.state() == AbsenceFilter::State::kReady ? "ready" : "scan", f.scan_pct());
    auto head = [&db] {
        auto t = db.begin_read();
        return t ? db.get_meta(*t) : Meta{};
    };
    auto next_ckpt = std::chrono::steady_clock::now() + std::chrono::seconds(AbsenceFilter::kCheckpointSeconds);
    unsigned errors = 0;
    while (f.state() == AbsenceFilter::State::kBuilding && !f.scan_done()) {
        if (f.build_step(db) == AbsenceFilter::kStepError) {
            if (++errors > 100) {
                std::fprintf(stderr, "absent filter: scan io errors\n");
                return 1;
            }
            continue;
        }
        if (std::chrono::steady_clock::now() >= next_ckpt) {
            next_ckpt = std::chrono::steady_clock::now() + std::chrono::seconds(AbsenceFilter::kCheckpointSeconds);
            const Meta m = head();
            (void)f.save(file, m.head, m.head_hash);
            std::printf("{\"absent_build\":\"checkpoint\",\"pct\":%u}\n", f.scan_pct());
            std::fflush(stdout);
        }
    }
    f.finish_build();
    const Meta m = head();
    if (!f.save(file, m.head, m.head_hash)) {
        std::fprintf(stderr, "absent filter: save failed\n");
        return 1;
    }
    std::printf("{\"absent_build\":\"ready\",\"height\":%llu,\"keys\":%llu,\"gib\":%zu}\n",
                static_cast<unsigned long long>(m.head), static_cast<unsigned long long>(f.keys()), f.gib());
    return 0;
}

}  // namespace zilkworm::host
