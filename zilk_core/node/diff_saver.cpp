// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include "diff_saver.hpp"

#include <chrono>
#include <cstdio>
#include <optional>
#include <string>
#include <system_error>

#include <zilk_core/node/db_trace.hpp>  // --db-trace role 14
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/z6s.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

namespace {

std::string hex_of(const evmc::bytes32& h) { return "0x" + silkworm::to_hex(ByteView{h.bytes, 32}); }

//! The block hash a Z6SD file says it ends at, or nullopt when there is no
//! readable file (the header is parsed from the mapping; no checksum pass).
std::optional<evmc::bytes32> file_block_hash(const std::filesystem::path& p) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec)) return std::nullopt;
    z6s::Reader r;
    if (!r.open(p)) return std::nullopt;
    if (!r.header().is_diff()) return std::nullopt;
    return r.header().block_hash;
}

}  // namespace

DiffSaver::DiffSaver(const HostDb& db, DiffSaverOptions opt) : db_{db}, opt_{std::move(opt)} {
    worker_ = std::thread{[this] { run_(); }};
}

DiffSaver::~DiffSaver() { stop(); }

std::filesystem::path DiffSaver::file_name(const std::filesystem::path& dir, uint64_t from, uint64_t to) {
    return dir / ("diff-" + std::to_string(from) + "-" + std::to_string(to) + ".z6s");
}

DiffSaver::Stats DiffSaver::stats() const {
    std::lock_guard lk{mu_};
    return stats_;
}

void DiffSaver::notify(uint64_t head) {
    if (opt_.every == 0 || head < opt_.lag) return;
    const uint64_t b = ((head - opt_.lag) / opt_.every) * opt_.every;
    if (b == 0) return;
    std::lock_guard lk{mu_};
    if (stop_ || b <= last_enqueued_) return;
    // The first boundary seen is the only one enqueued: a node that starts
    // (or restarts) deep into the chain does not backfill, and could not --
    // with retention ~ every + lag + 64, a boundary older than the newest one
    // or two has already had its journal pruned. After that, every boundary
    // the head crossed since the last call (a gap of blocks landed by a range
    // apply has no journal, and the worker says so for each).
    uint64_t first = last_enqueued_ == 0 ? b : last_enqueued_ + opt_.every;
    if (b - first > 4 * opt_.every) first = b - 4 * opt_.every;  // cap a long gap's backlog
    for (uint64_t x = first; x <= b; x += opt_.every) queue_.push_back(x);
    last_enqueued_ = b;
    cv_.notify_one();
}

void DiffSaver::stop() {
    {
        std::lock_guard lk{mu_};
        stop_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) worker_.join();
}

void DiffSaver::run_() {
    const dbtrace::RoleScope rpc_role{dbtrace::kRoleRpc};  // --db-trace role 14: RPC, diff, export
    for (;;) {
        uint64_t to = 0;
        {
            std::unique_lock lk{mu_};
            cv_.wait(lk, [&] { return stop_ || !queue_.empty(); });
            if (stop_) return;  // what is still queued is left for the next run
            to = queue_.front();
            queue_.pop_front();
        }
        write_one_(to);
    }
}

void DiffSaver::write_one_(uint64_t to) {
    const uint64_t from = to - opt_.every;
    const auto final_path = file_name(opt_.dir, from, to);
    const auto tmp_path = std::filesystem::path{final_path.string() + ".tmp"};
    auto count = [&](uint64_t Stats::*field) {
        std::lock_guard lk{mu_};
        ++(stats_.*field);
    };
    auto line = [&](const char* outcome, const std::string& rest) {
        sys_println("{\"diff_saver\":\"" + std::string{outcome} + "\",\"from\":" + std::to_string(from) +
                    ",\"to\":" + std::to_string(to) + rest + "}");
    };

    // Already written for this very block? The canonical hash of `to` is
    // read under a transaction of this thread's own, released before
    // write_diff opens its own (one per thread).
    {
        std::optional<evmc::bytes32> canonical;
        if (auto rt = db_.begin_read()) canonical = db_.get_canonical(*rt, to);
        if (canonical) {
            if (const auto have = file_block_hash(final_path); have && *have == *canonical) {
                count(&Stats::skipped);
                line("skipped", ",\"why\":\"exists\",\"block_hash\":\"" + hex_of(*canonical) + "\"");
                return;
            }
        }
    }

    const auto t0 = std::chrono::steady_clock::now();
    const auto rep = bal::write_diff(db_, bal::WriteOptions{tmp_path, from, to, /*per_block=*/false});
    const auto secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::error_code ec;
    if (!rep) {
        std::filesystem::remove(tmp_path, ec);
        if (rep.error() == Error::kNotFound) {
            count(&Stats::skipped);
            line("skipped", ",\"why\":\"journal gap\"");
        } else {
            count(&Stats::failed);
            line("failed", ",\"why\":\"" + std::string{to_string(rep.error())} + "\"");
        }
        return;
    }
    const auto bytes = std::filesystem::file_size(tmp_path, ec);
    std::filesystem::rename(tmp_path, final_path, ec);
    if (ec) {
        std::filesystem::remove(tmp_path, ec);
        count(&Stats::failed);
        line("failed", ",\"why\":\"rename: " + ec.message() + "\"");
        return;
    }
    const auto hash = file_block_hash(final_path);
    count(&Stats::written);
    char secs_s[32];
    std::snprintf(secs_s, sizeof secs_s, "%.3f", secs);
    line("written", ",\"bytes\":" + std::to_string(bytes) + ",\"block_hash\":\"" +
                        hex_of(hash ? *hash : evmc::bytes32{}) + "\",\"state_root\":\"" + hex_of(rep->to_state_root) +
                        "\",\"seconds\":" + secs_s);
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
