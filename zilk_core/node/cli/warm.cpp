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
#include <fstream>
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
        "          [--storage-addrs <file>] [--dry-run]\n"
        "          [--max-gib N] [--progress-every-s 10] [--pace-ms N] [--renew-ms 2000]\n"
        "\n"
        "  --db <path>            state database (opened read-only)\n"
        "  --extent-dir <dir>     extent region of a split store (opened read-only, never walked)\n"
        "  --tables <a,b>         tables to walk (default accounts,code)\n"
        "  --storage              walk the storage table too\n"
        "  --storage-addrs <file> walk only these storage addresses: one 0x.. per line, # comment\n"
        "  --dry-run              with --storage-addrs: count dups per address, walk nothing\n"
        "  --max-gib <N>          stop after N GiB of key+value bytes read (N > 0)\n"
        "  --progress-every-s <N> seconds between JSON progress lines (default 10)\n"
        "  --pace-ms <N>          sleep N ms between batches\n"
        "  --renew-ms <N>         read-transaction lifetime bound (default 2000)\n"
        "\n"
        "Each progress line: {\"table\":...,\"rows\":...,\"bytes\":...,\"seconds\":...}\n"
        "With --storage-addrs the table list is ignored: one line per address, then a summary\n"
        "{\"addresses\":...,\"rows\":...,\"bytes\":...,\"capped\":...}.\n"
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

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// "0x" + 40 hex chars -> 20 bytes
bool parse_addr(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() != 42 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X')) return false;
    out.clear();
    out.reserve(20);
    for (size_t i = 2; i < s.size(); i += 2) {
        const int hi = hexval(s[i]), lo = hexval(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string addr_hex(const std::vector<uint8_t>& b) {
    static const char* const kDigits = "0123456789abcdef";
    std::string s = "0x";
    for (const uint8_t x : b) {
        s += kDigits[x >> 4];
        s += kDigits[x & 15];
    }
    return s;
}

std::string trim(const std::string& s) {
    const auto b = s.find_first_not_of(" \t\r");
    if (b == std::string::npos) return {};
    return s.substr(b, s.find_last_not_of(" \t\r") - b + 1);
}

//! --storage-addrs file: one 0x.. per line, blank lines and # comments ignored.
bool load_addrs(const std::string& path, std::vector<std::vector<uint8_t>>& out) {
    std::ifstream f{path};
    if (!f) {
        std::fprintf(stderr, "cannot open %s\n", path.c_str());
        return false;
    }
    std::string line;
    for (int ln = 1; std::getline(f, line); ++ln) {
        const std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        std::vector<uint8_t> a;
        if (!parse_addr(t, a)) {
            std::fprintf(stderr, "%s:%d: not a 0x address: %s\n", path.c_str(), ln, t.c_str());
            return false;
        }
        out.push_back(std::move(a));
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    std::string db_path, extent_dir;
    std::string tables_arg = "accounts,code";
    std::string addrs_path;
    bool want_storage = false, dry_run = false;
    double max_gib = 0, progress_every_s = 10;
    uint64_t pace_ms = 0, renew_ms = 2000;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--db" && i + 1 < argc) db_path = argv[++i];
        else if (a == "--extent-dir" && i + 1 < argc) extent_dir = argv[++i];
        else if (a == "--tables" && i + 1 < argc) tables_arg = argv[++i];
        else if (a == "--storage") want_storage = true;
        else if (a == "--storage-addrs" && i + 1 < argc) addrs_path = argv[++i];
        else if (a == "--dry-run") dry_run = true;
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
    if (dry_run && addrs_path.empty()) {
        std::fprintf(stderr, "--dry-run needs --storage-addrs\n");
        return 2;
    }
    std::vector<std::vector<uint8_t>> addrs;
    if (!addrs_path.empty() && !load_addrs(addrs_path, addrs)) return 2;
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

    if (dry_run) {  // size the hot set: counts only, no walk
        uint64_t total = 0;
        for (const auto& key : addrs) {
            auto n = dup_count(**db, "storage", key);
            if (!n) {
                std::fprintf(stderr, "storage: %s\n", to_string(n.error()));
                return 1;
            }
            std::printf("{\"addr\":\"%s\",\"dups\":%llu,\"est_bytes\":%llu}\n",
                        addr_hex(key).c_str(), static_cast<unsigned long long>(*n),
                        static_cast<unsigned long long>(*n * 64));
            total += *n;
        }
        std::fflush(stdout);
        std::printf(
            "{\"addresses\":%zu,\"dups\":%llu,\"est_bytes\":%llu,\"dry_run\":true}\n",
            addrs.size(), static_cast<unsigned long long>(total),
            static_cast<unsigned long long>(total * 64));
        return 0;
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

    if (!addrs_path.empty()) {  // per-address mode replaces the table walk
        for (const auto& key : addrs) {
            const std::string hex = addr_hex(key);
            wo.only_key = key;
            // 0 means uncapped: a used-up budget hands the next address 1 byte, not 0
            wo.max_bytes = budget == 0 ? 0 : (used >= budget ? 1 : budget - used);
            const auto progress = [&](const char*, uint64_t rows, uint64_t bytes, double secs) {
                if (g_stop != 0) return false;
                const auto now = std::chrono::steady_clock::now();
                if (std::chrono::duration<double>(now - last_progress).count() < progress_every_s) {
                    return true;
                }
                last_progress = now;
                std::printf("{\"addr\":\"%s\",\"rows\":%llu,\"bytes\":%llu,\"seconds\":%.3f}\n",
                            hex.c_str(), static_cast<unsigned long long>(rows),
                            static_cast<unsigned long long>(bytes), secs);
                std::fflush(stdout);
                return true;
            };
            auto r = warm_table(**db, "storage", wo, progress);
            if (!r) {
                std::printf("{\"addr\":\"%s\",\"error\":\"%s\"}\n", hex.c_str(),
                            to_string(r.error()));
                std::fflush(stdout);
                std::fprintf(stderr, "storage: %s\n", to_string(r.error()));
                return 1;
            }
            if (r->rows == 0) {
                std::printf("{\"addr\":\"%s\",\"skipped\":true}\n", hex.c_str());  // key absent
            } else {
                std::printf(
                    "{\"addr\":\"%s\",\"rows\":%llu,\"bytes\":%llu,\"seconds\":%.3f,"
                    "\"final\":true}\n",
                    hex.c_str(), static_cast<unsigned long long>(r->rows),
                    static_cast<unsigned long long>(r->bytes), r->seconds);
            }
            std::fflush(stdout);
            total_rows += r->rows;
            used += r->bytes;
            if (r->capped) {
                capped = true;
                break;  // --max-gib: no budget left for another address
            }
            if (g_stop != 0) break;
        }
        const double secs =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        std::printf(
            "{\"addresses\":%zu,\"rows\":%llu,\"bytes\":%llu,\"seconds\":%.3f,\"capped\":%s}\n",
            addrs.size(), static_cast<unsigned long long>(total_rows),
            static_cast<unsigned long long>(used), secs, capped ? "true" : "false");
        return g_stop != 0 ? 130 : 0;
    }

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