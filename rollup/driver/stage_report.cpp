// SPDX-License-Identifier: Apache-2.0
// `z6m_rollup stage-report <store>`: seconds and share per stage of one range.
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <ostream>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "driver.hpp"
#include "parse_u64.hpp"

namespace zilk::rollup {
namespace {

using nlohmann::json;

uint64_t u64(const json& e, const char* k) {
    return e.contains(k) && e[k].is_number_unsigned() ? e[k].get<uint64_t>() : 0;
}

uint64_t stage(const json& e, const char* k) {
    return e.contains("remoteStageMs") && e["remoteStageMs"].is_object() ? u64(e["remoteStageMs"], k) : 0;
}

struct Row {
    std::string name, scope;
    uint64_t ms = 0;
    unsigned jobs = 0;
};

std::string fixed(double v, int places) {
    char b[64];
    std::snprintf(b, sizeof b, "%.*f", places, v);
    return b;
}

}  // namespace

int run_stage_report(const std::vector<std::string>& args, std::ostream& out, std::ostream& err) {
    constexpr const char* usage = "usage: z6m_rollup stage-report STORE [--from A --to B] (default: the last range run in STORE)\n";
    if (args.empty()) {
        err << usage;
        return 2;
    }
    const std::filesystem::path store = args[0];
    uint64_t from = 0, to = 0;
    for (size_t i = 1; i < args.size(); ++i) {
        if ((args[i] == "--from" || args[i] == "--to") && i + 1 < args.size()) {
            if (!parse_u64(args[i + 1], args[i] == "--from" ? from : to)) {
                err << "error: bad " << args[i] << "\n" << usage;
                return 2;
            }
            ++i;
        } else {
            err << "error: unknown argument '" << args[i] << "'\n" << usage;
            return 2;
        }
    }
    std::ifstream in(store / "events.jsonl");
    if (!in) {
        err << "error: cannot read " << (store / "events.jsonl").string() << "\n";
        return 1;
    }
    std::vector<json> events;
    for (std::string line; std::getline(in, line);) {
        auto j = json::parse(line, nullptr, false);
        if (j.is_object()) events.push_back(std::move(j));
    }
    // The last run of the range: events after the previous run of it ended.
    size_t last_run = events.size();
    for (size_t i = events.size(); i-- > 0;) {
        const json& e = events[i];
        if (e.value("event", "") != "job" || e.value("kind", "") != "run") continue;
        if (from != 0 && (u64(e, "from") != from || u64(e, "to") != to)) continue;
        from = u64(e, "from");
        to = u64(e, "to");
        last_run = i;
        break;
    }
    if (last_run == events.size()) {
        err << "error: no finished range run in " << store.string() << "\n";
        return 1;
    }
    size_t begin = 0;
    for (size_t i = last_run; i-- > 0;)
        if (events[i].value("event", "") == "job" && events[i].value("kind", "") == "run" && u64(events[i], "from") == from &&
            u64(events[i], "to") == to) {
            begin = i + 1;
            break;
        }
    std::vector<Row> rows = {{"witness fetch", "block", 0, 0},  {"local execute", "block", 0, 0}, {"framing", "block", 0, 0},
                             {"upload", "block", 0, 0},         {"server queue", "block", 0, 0}, {"gpu lock", "block", 0, 0},
                             {"start", "block", 0, 0},          {"server pre-execute", "block", 0, 0},
                             {"server execute", "block", 0, 0}, {"prove", "block", 0, 0},        {"download", "block", 0, 0},
                             {"poll gap", "block", 0, 0},       {"inspect", "block", 0, 0},      {"fold", "range", 0, 0},
                             {"fold gpu lock", "range", 0, 0},  {"fold verify", "range", 0, 0},  {"wrap", "range", 0, 0},
                             {"wrap gpu lock", "range", 0, 0},  {"wrap verify", "range", 0, 0},  {"calldata", "range", 0, 0},
                             {"submit", "range", 0, 0},         {"confirm", "range", 0, 0}};
    auto add = [&](const char* name, uint64_t ms) {
        for (auto& r : rows)
            if (r.name == name && ms > 0) {
                r.ms += ms;
                ++r.jobs;
            }
    };
    json range_done;
    uint64_t wall = 0, verify_wait = 0, ahead = 0, upload_bytes = 0, raw_bytes = 0, block_proofs = 0, wait_ms = 0, waits = 0;
    uint64_t covered = 0, prove_ms = 0, max_blocks = 0;
    std::map<std::string, unsigned> sources;
    for (size_t i = begin; i < events.size(); ++i) {
        const json& e = events[i];
        const std::string kind = e.value("kind", ""), result = e.value("result", "");
        if (u64(e, "from") != from || u64(e, "to") != to) continue;
        // The live loop settles a range after its run event.
        if ((i > last_run) != (kind == "settle")) continue;
        if (kind == "run") wall = u64(e, "durationMs");
        if (result != "done") continue;
        if (kind == "witness") {
            add("witness fetch", u64(e, "witnessFetchMs"));
            if (e.contains("witnessWaitMs")) {
                wait_ms += u64(e, "witnessWaitMs");
                ++waits;
            }
            ++sources[e.value("witnessSource", e.value("source", "?"))];
        }
        if (kind == "range") range_done = e;
        if (kind == "proof_fetch") {  // range job: lazy block proof fetch
            add("download", u64(e, "downloadMs"));
            add("inspect", u64(e, "inspectMs"));
        }
        if (kind == "block") {
            ++block_proofs;
            const uint64_t k_blocks = std::max<uint64_t>(1, u64(e, "blocks"));
            covered += k_blocks;
            max_blocks = std::max(max_blocks, k_blocks);
            prove_ms += stage(e, "prove") != 0 ? stage(e, "prove") : u64(e, "proveMs");
            add("local execute", u64(e, "localExecuteMs"));
            add("framing", u64(e, "framingMs"));
            add("upload", u64(e, "uploadMs"));
            add("server queue", u64(e, "queueMs"));
            add("gpu lock", u64(e, "gpuLockMs"));
            add("start", u64(e, "startMs"));
            add("server pre-execute", u64(e, "preExecuteMs"));
            add("server execute", u64(e, "executeMs"));
            add("prove", stage(e, "prove") != 0 ? stage(e, "prove") : u64(e, "proveMs"));
            add("download", u64(e, "downloadMs"));
            add("poll gap", u64(e, "pollGapMs"));
            add("inspect", u64(e, "inspectMs"));
            ahead += u64(e, "uploadAhead");
            upload_bytes += u64(e, "uploadBytes");
            raw_bytes += u64(e, "rawBytes");
        }
        if (kind == "fold") {
            add("fold", u64(e, "foldMs"));
            add("fold gpu lock", u64(e, "gpuLockMs"));
            add("fold verify", u64(e, "verifyMs"));
            verify_wait += u64(e, "verifyWaitMs");
        }
        if (kind == "wrap") {
            add("wrap", u64(e, "wrapMs"));
            add("wrap gpu lock", u64(e, "gpuLockMs"));
            add("wrap verify", u64(e, "verifyMs"));
        }
        if (kind == "calldata") add("calldata", u64(e, "calldataMs"));
        if (kind == "settle") {  // live loop hooks
            add("submit", u64(e, "submitMs"));
            add("confirm", u64(e, "confirmMs"));
        }
    }
    uint64_t total = 0;
    for (const auto& r : rows) total += r.ms;
    out << "range " << from << "-" << to << ": " << block_proofs << " block proofs covering " << covered << " blocks, range wall " << fixed(static_cast<double>(wall) / 1000.0, 1) << " s\n\n";
    out << "| Stage | Scope | Count | Total s | Mean s | Share |\n|---|---|---|---|---|---|\n";
    for (const auto& r : rows)
        out << "| " << r.name << " | " << r.scope << " | " << r.jobs << " | " << fixed(static_cast<double>(r.ms) / 1000.0, 2) << " | "
            << fixed(r.jobs ? static_cast<double>(r.ms) / 1000.0 / r.jobs : 0.0, 2) << " | "
            << fixed(total ? 100.0 * static_cast<double>(r.ms) / static_cast<double>(total) : 0.0, 1) << "% |\n";
    out << "| sum of stages | | | " << fixed(static_cast<double>(total) / 1000.0, 2) << " | | 100.0% |\n";
    out << "| witness wait (inside witness fetch) | block | " << waits << " | " << fixed(static_cast<double>(wait_ms) / 1000.0, 3) << " | | |\n\n";
    if (range_done.is_object()) {
        const double server = static_cast<double>(u64(range_done, "serverWallMs")) / 1000.0;
        const double client = static_cast<double>(u64(range_done, "clientWallMs")) / 1000.0;
        const double gpu = static_cast<double>(u64(range_done, "gpuMs")) / 1000.0;
        const double lock = static_cast<double>(u64(range_done, "gpuLockMs")) / 1000.0;
        out << "Range job " << range_done.value("rangeId", "?").substr(0, 16) << ": first PUT to result ready " << fixed(server, 1)
            << " s on the server, " << fixed(client, 1) << " s at the client; GPU busy " << fixed(gpu, 1)
            << " card-s (prove, aggregate, wrap, start); GPU lock wait " << fixed(lock, 1) << " s; wall less lock wait "
            << fixed(server > lock ? server - lock : 0.0, 1) << " s; cards " << range_done.value("gpus", json::array()).dump() << ".\n";
    }
    if (block_proofs > 0)
        out << "Block proofs: " << block_proofs << " covering " << covered << " blocks (largest " << max_blocks << "); GPU prove "
            << fixed(static_cast<double>(prove_ms) / 1000.0 / static_cast<double>(block_proofs), 2) << " s per proof, "
            << fixed(static_cast<double>(prove_ms) / 1000.0 / static_cast<double>(std::max<uint64_t>(covered, 1)), 2) << " s per block.\n";
    out << "Witness sources:";
    for (const auto& [src, n] : sources) out << " " << src << " " << n;
    out << (sources.empty() ? " none fetched\n" : "\n");
    out << "Uploads ahead: " << ahead << " of " << block_proofs << "; upload bytes " << upload_bytes << " (raw " << raw_bytes
        << "); fold verify blocking " << fixed(static_cast<double>(verify_wait) / 1000.0, 2) << " s.\n";
    out << "Stages overlap under the upload-ahead pipeline, so the sum can exceed the wall time.\n";
    return 0;
}

}  // namespace zilk::rollup
