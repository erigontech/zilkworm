// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_warm -- pull whole tables into the page cache with a read cursor.
//
// Opened read-only and never holding a write transaction, so it is safe beside
// a running node; the read transaction is renewed every ~2 s (warm_walk.hpp)
// so the walk does not pin pages the writer has freed. Progress is one JSON
// object per line.

#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

#include <zilk_core/node/cli/uint_flag.hpp>
#include <zilk_core/node/cli/warm_walk.hpp>
#include <zilk_core/node/host_db.hpp>

using namespace zilkworm::host;

namespace {

// budget = max-gib << 30 must stay inside uint64
constexpr double kMaxGib = static_cast<double>(UINT64_MAX >> 30);
constexpr double kUnbounded = std::numeric_limits<double>::max();

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

void usage() {
    std::puts(
        "z6m_warm --db <state.mdbx> [--extent-dir <dir>] [--tables accounts,code] [--storage]\n"
        "          [--max-gib N] [--progress-every-s 10] [--pace-ms N] [--renew-ms 2000]\n"
        "\n"
        "  --db <path>            state database (opened read-only)\n"
        "  --extent-dir <dir>     extent region of a split store (opened read-only, never walked)\n"
        "  --tables <a,b>         tables to walk (default accounts,code)\n"
        "  --storage              walk the storage table too\n"
        "  --max-gib <N>          stop after N GiB of key+value bytes read (N > 0)\n"
        "  --progress-every-s <N> seconds between JSON progress lines (default 10)\n"
        "  --pace-ms <N>          sleep N ms between batches\n"
        "  --renew-ms <N>         read-transaction lifetime bound (default 2000)\n"
        "\n"
        "Each progress line: {\"table\":...,\"rows\":...,\"bytes\":...,\"seconds\":...}\n"
        "A numeric flag that is negative, not a number or out of range exits 2.\n"
        "SIGINT/SIGTERM stops at the next batch edge, prints the summary, exits 130.\n");
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    size_t b = 0;
    for (;;) {
        const size_t e = s.find(sep, b);
        if (e == std::string::npos) {
            if (b < s.size()) out.push_back(s.substr(b));
            return out;
        }
        out.push_back(s.substr(b, e - b));
        b = e + 1;
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::string db_path, extent_dir;
    std::string tables_arg = "accounts,code";
    bool want_storage = false;
    double max_gib = 0, progress_every_s = 10;
    uint64_t pace_ms = 0, renew_ms = 2000;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--db" && i + 1 < argc) db_path = argv[++i];
        else if (a == "--extent-dir" && i + 1 < argc) extent_dir = argv[++i];
        else if (a == "--tables" && i + 1 < argc) tables_arg = argv[++i];
        else if (a == "--storage") want_storage = true;
        else if (a == "--max-gib" && i + 1 < argc) {
            const std::string v = argv[++i];
            if (!cli::dbl_flag("--max-gib", v, -kUnbounded, kMaxGib, max_gib)) return 2;
            if (max_gib <= 0) {
                cli::bad_flag("--max-gib", v, "must be > 0");
                return 2;
            }
        } else if (a == "--progress-every-s" && i + 1 < argc) {
            if (!cli::dbl_flag("--progress-every-s", argv[++i], 0.0, kUnbounded, progress_every_s))
                return 2;
        } else if (a == "--pace-ms" && i + 1 < argc) {
            if (!cli::uint_flag("--pace-ms", argv[++i], 0, UINT64_MAX, pace_ms)) return 2;
        } else if (a == "--renew-ms" && i + 1 < argc) {
            if (!cli::uint_flag("--renew-ms", argv[++i], 0, UINT64_MAX, renew_ms)) return 2;
        } else if (a == "-h" || a == "--help") {
            usage();
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", a.c_str());
            usage();
            return 2;
        }
    }
    if (db_path.empty()) {
        usage();
        return 2;
    }
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    std::vector<std::string> tables = split(tables_arg, ',');
    if (want_storage) {
        bool have = false;
        for (const auto& t : tables) have = have || t == "storage";
        if (!have) tables.push_back("storage");
    }

    HostDb::Options o{};
    o.read_only = true;  // beside a running node: a look, never a write
    o.extent_dir = extent_dir;  // split store: without the region open_dbis refuses the store
    auto db = HostDb::open(db_path, o);
    if (!db) {
        std::fprintf(stderr, "cannot open %s: %s\n", db_path.c_str(), to_string(db.error()));
        return 1;
    }

    WarmOpts wo;
    wo.pace_ms = pace_ms;
    wo.renew_ms = renew_ms;
    const uint64_t budget = max_gib > 0 ? static_cast<uint64_t>(max_gib * (1ull << 30)) : 0;
    uint64_t used = 0;
    const auto t0 = std::chrono::steady_clock::now();
    auto last_progress = t0;
    uint64_t total_rows = 0;
    bool capped = false;

    for (const auto& table : tables) {
        // 0 means uncapped: a used-up budget hands the next table 1 byte, not 0
        wo.max_bytes = budget == 0 ? 0 : (used >= budget ? 1 : budget - used);
        const auto progress = [&](const char* t, uint64_t rows, uint64_t bytes, double secs) {
            if (g_stop != 0) return false;  // stops this table; main then prints the summary
            const auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration<double>(now - last_progress).count() < progress_every_s) {
                return true;
            }
            last_progress = now;
            std::printf("{\"table\":\"%s\",\"rows\":%llu,\"bytes\":%llu,\"seconds\":%.3f}\n", t,
                        static_cast<unsigned long long>(rows),
                        static_cast<unsigned long long>(bytes), secs);
            std::fflush(stdout);
            return true;
        };
        auto r = warm_table(**db, table, wo, progress);
        if (!r) {
            std::printf("{\"table\":\"%s\",\"error\":\"%s\"}\n", table.c_str(), to_string(r.error()));
            std::fflush(stdout);
            std::fprintf(stderr, "%s: %s\n", table.c_str(), to_string(r.error()));
            return 1;
        }
        std::printf(
            "{\"table\":\"%s\",\"rows\":%llu,\"bytes\":%llu,\"seconds\":%.3f,\"final\":true}\n",
            table.c_str(), static_cast<unsigned long long>(r->rows),
            static_cast<unsigned long long>(r->bytes), r->seconds);
        std::fflush(stdout);
        total_rows += r->rows;
        used += r->bytes;
        if (r->capped) {
            capped = true;
            break;  // --max-gib: no budget left for another table
        }
        if (g_stop != 0) break;  // signal: no next table
    }

    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::printf("{\"tables\":%zu,\"rows\":%llu,\"bytes\":%llu,\"seconds\":%.3f,\"capped\":%s}\n",
                tables.size(), static_cast<unsigned long long>(total_rows),
                static_cast<unsigned long long>(used), secs, capped ? "true" : "false");
    return g_stop != 0 ? 130 : 0;  // summary is out before the shell sees 130
}