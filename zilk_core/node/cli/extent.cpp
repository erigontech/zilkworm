// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_extent: build an extent region (extent_store.hpp) for the account trie
// from a path-keyed store, and verify it against that store.
//
//   z6m_extent build  <state.mdbx> <region_dir> [--k N] [--base-log2 N] [--fill F] [--limit ROWS]
//   z6m_extent verify <state.mdbx> <region_dir> [--k N] [--base-log2 N] [--samples N]
//
// build reads nodes_p rows of the account trie at depth >= k in key order and
// packs them; verify sweeps the region against nodes_p both ways, byte for
// byte, then times random point reads in both stores.

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include <zilk_core/node/extent_store.hpp>
#include <zilk_core/node/host_db.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

double secs_since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

int usage() {
    std::fprintf(stderr,
                 "usage: z6m_extent build  <state.mdbx> <region_dir> [--k N] [--base-log2 N] [--fill F] [--limit ROWS]\n"
                 "       z6m_extent verify <state.mdbx> <region_dir> [--k N] [--base-log2 N] [--samples N]\n"
                 "       z6m_extent timing <state.mdbx> <region_dir> [--k N] [--base-log2 N] [--samples N]"
                 " [--prefault on|off|slots] [--map-random on|off]\n"
                 "       z6m_extent stats  <state.mdbx> <region_dir> [--k N] [--base-log2 N]   (extent size classes; db not opened)\n");
    return 2;
}

struct Args {
    std::string cmd;
    std::filesystem::path db, region;
    ExtentRegion::Options o{};
    uint64_t limit{0};
    size_t samples{200000};
};

void print_stats(const char* tag, const ExtentRegion::Stats& st, double s) {
    std::printf("{\"%s\":{\"extents\":%llu,\"by_class\":[", tag, static_cast<unsigned long long>(st.extents));
    for (int c = 0; c < 8; ++c) std::printf("%s%llu", c ? "," : "", static_cast<unsigned long long>(st.extents_by_class[c]));
    std::printf("],\"records\":%llu,\"record_bytes\":%llu,\"file_bytes\":%llu,\"moves\":%llu,"
                "\"compactions\":%llu,\"s\":%.0f}}\n",
                static_cast<unsigned long long>(st.records), static_cast<unsigned long long>(st.record_bytes),
                static_cast<unsigned long long>(st.file_bytes), static_cast<unsigned long long>(st.moves),
                static_cast<unsigned long long>(st.compactions), s);
    std::fflush(stdout);
}

int run_build(const Args& a) {
    HostDb::Options ho{};
    ho.read_only = true;
    auto db = HostDb::open(a.db, ho);
    if (!db) {
        std::fprintf(stderr, "open db failed: %s\n", to_string(db.error()));
        return 1;
    }
    auto region = ExtentRegion::open(a.region, "account", a.o);
    if (!region) {
        std::fprintf(stderr, "open region failed: %s\n", to_string(region.error()));
        return 1;
    }
    if ((*region)->stats().extents != 0) {
        std::fprintf(stderr, "region is not empty\n");
        return 1;
    }
    const auto t0 = std::chrono::steady_clock::now();
    ExtentRegion::Builder b{**region};
    uint64_t rows = 0, crown = 0, added = 0, row_bytes = 0;
    std::array<uint8_t, 64> resume{};
    size_t resume_len = 0;
    bool started = false, done = false;
    while (!done) {
        auto r = (*db)->begin_read();
        if (!r) return 1;
        auto cur = (*db)->node_cursor(*r);
        if (!cur) return 1;
        bool ok = cur->seek(evmc::bytes32{}, {resume.data(), resume_len});
        if (started && ok) ok = cur->next();
        started = true;
        size_t in_txn = 0;
        for (; ok && evmc::is_zero(cur->owner()); ok = cur->next()) {
            ++rows;
            ++in_txn;
            if (!(*region)->covers(cur->path())) {
                ++crown;
            } else {
                if (auto x = b.add(cur->path(), cur->raw()); !x) {
                    std::fprintf(stderr, "add failed at row %llu: %s\n",
                                 static_cast<unsigned long long>(rows), to_string(x.error()));
                    return 1;
                }
                ++added;
                row_bytes += cur->raw().size();
            }
            if ((rows % 20'000'000) == 0) {
                std::printf("{\"build\":\"progress\",\"rows\":%llu,\"added\":%llu,\"s\":%.0f}\n",
                            static_cast<unsigned long long>(rows), static_cast<unsigned long long>(added),
                            secs_since(t0));
                print_stats("stats", (*region)->stats(), secs_since(t0));
            }
            if (a.limit != 0 && rows >= a.limit) {
                done = true;
                break;
            }
            if (in_txn >= 20'000'000) {
                resume_len = cur->path().size();
                std::memcpy(resume.data(), cur->path().data(), resume_len);
                break;
            }
        }
        if (!ok || !evmc::is_zero(cur->owner())) done = true;
    }
    if (auto x = b.finish(); !x) {
        std::fprintf(stderr, "finish failed: %s\n", to_string(x.error()));
        return 1;
    }
    std::printf("{\"build\":\"done\",\"account_rows\":%llu,\"crown_rows\":%llu,\"added\":%llu,"
                "\"nodes_p_row_bytes\":%llu,\"s\":%.0f}\n",
                static_cast<unsigned long long>(rows), static_cast<unsigned long long>(crown),
                static_cast<unsigned long long>(added), static_cast<unsigned long long>(row_bytes),
                secs_since(t0));
    print_stats("stats", (*region)->stats(), secs_since(t0));
    return 0;
}

//! Cold and warm point reads in both stores over the same random positions,
//! without a sweep: positions are sampled from random extents, then the page
//! cache is dropped for both files.
int run_timing(const Args& a) {
    HostDb::Options ho{};
    ho.read_only = true;
    auto db = HostDb::open(a.db, ho);
    if (!db) {
        std::fprintf(stderr, "open db failed: %s\n", to_string(db.error()));
        return 1;
    }
    auto ro = a.o;
    ro.read_only = true;
    auto region = ExtentRegion::open(a.region, "account", ro);
    if (!region) {
        std::fprintf(stderr, "open region failed: %s\n", to_string(region.error()));
        return 1;
    }
    std::mt19937_64 rng{7};
    const uint64_t prefixes = uint64_t{1} << (4 * a.o.prefix_nibbles);
    std::vector<std::vector<uint8_t>> sample;
    while (sample.size() < a.samples) {
        const uint64_t prefix = rng() % prefixes;
        const size_t n = (*region)->record_count(prefix);
        if (n == 0) continue;
        if (auto p = (*region)->nth_path(prefix, rng() % n)) sample.push_back(std::move(*p));
    }
    auto evict_db = [&] {
        const int fd = ::open(a.db.c_str(), O_RDONLY);
        if (fd >= 0) {
            ::posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
            ::close(fd);
        }
    };
    auto time_reads = [&](auto&& fn) {
        std::vector<double> us;
        us.reserve(sample.size());
        for (const auto& p : sample) {
            const auto t1 = std::chrono::steady_clock::now();
            fn(p);
            us.push_back(std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t1).count());
        }
        std::sort(us.begin(), us.end());
        auto q = [&](double f) { return us.empty() ? 0.0 : us[static_cast<size_t>(f * static_cast<double>(us.size() - 1))]; };
        return std::array<double, 4>{q(0.5), q(0.9), q(0.99), q(0.999)};
    };
    volatile size_t sink = 0;
    auto ext_read = [&](const std::vector<uint8_t>& p) {
        if (auto g = (*region)->get(p)) sink += g->size();
    };
    auto r = (*db)->begin_read();
    if (!r) return 1;
    auto db_read = [&](const std::vector<uint8_t>& p) {
        if (auto g = (*db)->get_node_row_raw(*r, evmc::bytes32{}, p)) sink += g->size();
    };
    auto print = [&](const char* tag, const std::array<double, 4>& e, const std::array<double, 4>& d) {
        const char* pm = a.o.prefault == ExtentPrefault::kOn ? "on"
                        : (a.o.prefault == ExtentPrefault::kSlots ? "slots" : "off");
        std::printf("{\"timing\":\"%s\",\"samples\":%zu,\"prefault\":\"%s\",\"map_random\":\"%s\","
                    "\"extent_us\":{\"p50\":%.1f,\"p90\":%.1f,\"p99\":%.1f,\"p999\":%.1f},"
                    "\"mdbx_us\":{\"p50\":%.1f,\"p90\":%.1f,\"p99\":%.1f,\"p999\":%.1f}}\n",
                    tag, sample.size(), pm, a.o.map_random ? "on" : "off", e[0], e[1], e[2], e[3], d[0], d[1],
                    d[2], d[3]);
        std::fflush(stdout);
    };
    // Cold: both caches dropped before each store's pass.
    (*region)->evict_cache();
    evict_db();
    const auto ext_cold = time_reads(ext_read);
    const auto db_cold = time_reads(db_read);
    print("cold", ext_cold, db_cold);
    // Warm: the same positions again, everything in the page cache.
    const auto ext_warm = time_reads(ext_read);
    const auto db_warm = time_reads(db_read);
    print("warm", ext_warm, db_warm);
    return 0;
}

int run_verify(const Args& a) {
    HostDb::Options ho{};
    ho.read_only = true;
    auto db = HostDb::open(a.db, ho);
    if (!db) {
        std::fprintf(stderr, "open db failed: %s\n", to_string(db.error()));
        return 1;
    }
    auto ro = a.o;
    ro.read_only = true;
    auto region = ExtentRegion::open(a.region, "account", ro);
    if (!region) {
        std::fprintf(stderr, "open region failed: %s\n", to_string(region.error()));
        return 1;
    }
    const auto t0 = std::chrono::steady_clock::now();

    // Reservoir of paths for the timing pass.
    std::mt19937_64 rng{1};
    std::vector<std::vector<uint8_t>> sample;
    sample.reserve(a.samples);

    // ---- region -> nodes_p -------------------------------------------------
    uint64_t in_region = 0, missing_in_db = 0, differ = 0;
    {
        auto r = (*db)->begin_read();
        if (!r) return 1;
        auto res = (*region)->for_each([&](std::span<const uint8_t> path, ByteView row) {
            ++in_region;
            auto raw = (*db)->get_node_row_raw(*r, evmc::bytes32{}, path);
            if (!raw) {
                ++missing_in_db;
            } else if (*raw != row) {
                ++differ;
            }
            if (sample.size() < a.samples) {
                sample.emplace_back(path.begin(), path.end());
            } else if (const uint64_t j = rng() % in_region; j < a.samples) {
                sample[j].assign(path.begin(), path.end());
            }
            if ((in_region % 50'000'000) == 0) {
                std::printf("{\"verify\":\"region_sweep\",\"rows\":%llu,\"missing\":%llu,\"differ\":%llu,\"s\":%.0f}\n",
                            static_cast<unsigned long long>(in_region),
                            static_cast<unsigned long long>(missing_in_db),
                            static_cast<unsigned long long>(differ), secs_since(t0));
                std::fflush(stdout);
            }
            return true;
        });
        if (!res) return 1;
    }
    // ---- nodes_p -> region -------------------------------------------------
    uint64_t in_db = 0, missing_in_region = 0, differ2 = 0;
    {
        bool started = false, done = false;
        std::array<uint8_t, 64> resume{};
        size_t resume_len = 0;
        while (!done) {
            auto r = (*db)->begin_read();
            if (!r) return 1;
            auto cur = (*db)->node_cursor(*r);
            if (!cur) return 1;
            bool ok = cur->seek(evmc::bytes32{}, {resume.data(), resume_len});
            if (started && ok) ok = cur->next();
            started = true;
            size_t in_txn = 0;
            for (; ok && evmc::is_zero(cur->owner()); ok = cur->next()) {
                ++in_txn;
                if (!(*region)->covers(cur->path())) continue;
                ++in_db;
                auto got = (*region)->get(cur->path());
                if (!got) ++missing_in_region;
                else if (*got != cur->raw()) ++differ2;
                if (in_txn >= 20'000'000) {
                    resume_len = cur->path().size();
                    std::memcpy(resume.data(), cur->path().data(), resume_len);
                    break;
                }
            }
            if (!ok || !evmc::is_zero(cur->owner())) done = true;
        }
    }
    std::printf("{\"verify\":\"sweeps\",\"region_rows\":%llu,\"missing_in_db\":%llu,\"differ\":%llu,"
                "\"db_rows\":%llu,\"missing_in_region\":%llu,\"differ_rev\":%llu,\"s\":%.0f}\n",
                static_cast<unsigned long long>(in_region), static_cast<unsigned long long>(missing_in_db),
                static_cast<unsigned long long>(differ), static_cast<unsigned long long>(in_db),
                static_cast<unsigned long long>(missing_in_region), static_cast<unsigned long long>(differ2),
                secs_since(t0));
    std::fflush(stdout);

    // ---- point reads -------------------------------------------------------
    std::shuffle(sample.begin(), sample.end(), rng);
    auto time_reads = [&](auto&& fn) {
        std::vector<double> us;
        us.reserve(sample.size());
        for (const auto& p : sample) {
            const auto t1 = std::chrono::steady_clock::now();
            fn(p);
            us.push_back(std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t1).count());
        }
        std::sort(us.begin(), us.end());
        auto q = [&](double f) { return us.empty() ? 0.0 : us[static_cast<size_t>(f * static_cast<double>(us.size() - 1))]; };
        return std::array<double, 4>{q(0.5), q(0.9), q(0.99), q(0.999)};
    };
    volatile size_t sink = 0;
    const auto ext_q = time_reads([&](const std::vector<uint8_t>& p) {
        if (auto g = (*region)->get(p)) sink += g->size();
    });
    auto r = (*db)->begin_read();
    if (!r) return 1;
    const auto db_q = time_reads([&](const std::vector<uint8_t>& p) {
        if (auto g = (*db)->get_node_row_raw(*r, evmc::bytes32{}, p)) sink += g->size();
    });
    std::printf("{\"verify\":\"point_reads\",\"samples\":%zu,\"extent_us\":{\"p50\":%.1f,\"p90\":%.1f,\"p99\":%.1f,\"p999\":%.1f},"
                "\"mdbx_us\":{\"p50\":%.1f,\"p90\":%.1f,\"p99\":%.1f,\"p999\":%.1f}}\n",
                sample.size(), ext_q[0], ext_q[1], ext_q[2], ext_q[3], db_q[0], db_q[1], db_q[2], db_q[3]);
    print_stats("stats", (*region)->stats(), secs_since(t0));
    const bool ok = missing_in_db == 0 && differ == 0 && missing_in_region == 0 && differ2 == 0 &&
                    in_region == in_db;
    std::printf("{\"verify\":\"%s\"}\n", ok ? "ok" : "FAILED");
    return ok ? 0 : 1;
}

//! The region's extent size classes: how many extents in each, and the class sizes.
int run_stats(const Args& a) {
    auto ro = a.o;
    ro.read_only = true;
    auto region = ExtentRegion::open(a.region, "account", ro);
    if (!region) {
        std::fprintf(stderr, "open region failed: %s\n", to_string(region.error()));
        return 1;
    }
    std::printf("{\"class_kib\":[");
    for (int c = 0; c < 8; ++c) {
        std::printf("%s%llu", c ? "," : "", static_cast<unsigned long long>((1ull << (a.o.base_class_log2 + c)) >> 10));
    }
    std::printf("]}\n");
    print_stats("stats", (*region)->stats(), 0);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) return usage();
    Args a{};
    a.cmd = argv[1];
    a.db = argv[2];
    a.region = argv[3];
    for (int i = 4; i < argc; ++i) {
        const std::string s = argv[i];
        if (s == "--k" && i + 1 < argc) a.o.prefix_nibbles = static_cast<uint8_t>(std::atoi(argv[++i]));
        else if (s == "--base-log2" && i + 1 < argc) a.o.base_class_log2 = static_cast<uint8_t>(std::atoi(argv[++i]));
        else if (s == "--fill" && i + 1 < argc) a.o.build_fill = std::atof(argv[++i]);
        else if (s == "--limit" && i + 1 < argc) a.limit = std::strtoull(argv[++i], nullptr, 10);
        else if (s == "--samples" && i + 1 < argc) a.samples = std::strtoull(argv[++i], nullptr, 10);
        else if (s == "--no-prefault") a.o.prefault = ExtentPrefault::kOff;
        else if (s == "--map-random" && i + 1 < argc) {
            const std::string v = argv[++i];
            if (v != "on" && v != "off") return usage();
            a.o.map_random = v == "on";
        }
        else if (s == "--prefault" && i + 1 < argc) {
            const std::string v = argv[++i];
            if (v == "on") a.o.prefault = ExtentPrefault::kOn;
            else if (v == "off") a.o.prefault = ExtentPrefault::kOff;
            else if (v == "slots") a.o.prefault = ExtentPrefault::kSlots;
            else return usage();
        }
        else return usage();
    }
    if (a.cmd == "build") return run_build(a);
    if (a.cmd == "verify") return run_verify(a);
    if (a.cmd == "timing") return run_timing(a);
    if (a.cmd == "stats") return run_stats(a);
    return usage();
}
