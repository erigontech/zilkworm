// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --fold-parts: an early storage fold split over the root's 16 children (FoldSlots::split, run_part, combine_parts)
// must equal EarlyFoldWorker::run's serial fold: root, sink rows and unlinks in order, counters, nodes read.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <zilk_core/dev/parallel_folds.hpp>
#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>

namespace {

using silkworm::ByteView;
using silkworm::Bytes;
using silkworm::cmd::state_transition::combine_parts;
using silkworm::cmd::state_transition::EarlyFoldWorker;
using silkworm::cmd::state_transition::EarlyResult;
using silkworm::cmd::state_transition::FoldSlots;
using silkworm::cmd::state_transition::PartResult;
using zilkworm::HostBackend;
using zilkworm::host::BlockWriteSet;
using zilkworm::host::CollectingNodeSink;

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s{seed} {}
    uint64_t next() {
        uint64_t z = (s += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    uint32_t below(uint32_t n) { return static_cast<uint32_t>(next() % n); }
    bool pct(uint32_t p) { return below(100) < p; }
};

struct KeyLess {
    bool operator()(const evmc::bytes32& a, const evmc::bytes32& b) const { return std::memcmp(a.bytes, b.bytes, 32) < 0; }
};
using Slots = std::map<evmc::bytes32, evmc::bytes32, KeyLess>;

std::string hkey(const evmc::bytes32& h) { return std::string{reinterpret_cast<const char*>(h.bytes), 32}; }

//! A store's trie rows: by owner ++ path, and by hash.
struct MemNodes {
    std::map<std::string, std::pair<evmc::bytes32, Bytes>> by_path;
    std::unordered_map<std::string, Bytes> by_hash;
    static std::string path_key(const evmc::bytes32& owner, std::span<const uint8_t> path) {
        std::string k = hkey(owner);
        k.append(reinterpret_cast<const char*>(path.data()), path.size());
        return k;
    }
    void put(const BlockWriteSet::NodePut& p) {
        by_path[path_key(p.owner, std::span<const uint8_t>{p.path.data(), p.path_len})] = {p.hash, p.rlp};
        by_hash[hkey(p.hash)] = p.rlp;
    }
};

//! Node source over MemNodes that keeps the hashes it served (the fold's node reads). `fallback_every`: drop that share of
//! position reads, so the hash table answers them.
class MemBackend final : public HostBackend {
  public:
    explicit MemBackend(const MemNodes& n, uint32_t fallback_every = 0) : n_{n}, every_{fallback_every} {}
    bool get_account(const evmc::address&, zilkworm::Account&) const noexcept override { return false; }
    bool get_storage(const evmc::address&, const evmc::bytes32&, evmc::bytes32&) const noexcept override { return false; }
    ByteView get_code(const evmc::bytes32&,
                               std::shared_ptr<const Bytes>* /*held*/ = nullptr) const noexcept override { return {}; }
    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override {
        const auto it = n_.by_hash.find(hkey(h));
        if (it == n_.by_hash.end()) return std::nullopt;
        served(h);
        return ByteView{it->second.data(), it->second.size()};
    }
    std::optional<std::pair<evmc::bytes32, ByteView>> get_node_at(const evmc::bytes32& owner,
                                                                  std::span<const uint8_t> path) const noexcept override {
        if (every_ != 0) {
            uint32_t h = 2166136261u;
            for (const uint8_t b : path) h = (h ^ b) * 16777619u;
            if (h % every_ == 0) return std::nullopt;
        }
        const auto it = n_.by_path.find(MemNodes::path_key(owner, path));
        if (it == n_.by_path.end()) return std::nullopt;
        served(it->second.first);
        return std::make_pair(it->second.first, ByteView{it->second.second.data(), it->second.second.size()});
    }
    std::set<std::string> read() const {
        std::lock_guard lk{mu_};
        return read_;
    }

  private:
    void served(const evmc::bytes32& h) const noexcept {
        try {
            std::lock_guard lk{mu_};
            read_.insert(hkey(h));
        } catch (...) {
        }
    }
    const MemNodes& n_;
    uint32_t every_;
    mutable std::mutex mu_;
    mutable std::set<std::string> read_;
};

const evmc::address kAddr{0x42};

evmc::bytes32 rnd32(Rng& r) {
    evmc::bytes32 k{};
    for (size_t i = 0; i < 4; ++i) {
        const uint64_t x = r.next();
        std::memcpy(k.bytes + 8 * i, &x, 8);
    }
    return k;
}

//! A non-zero value: short (one byte) or full width.
evmc::bytes32 rnd_value(Rng& r) {
    evmc::bytes32 v{};
    if (r.pct(50)) v.bytes[31] = static_cast<uint8_t>(1 + r.below(255));
    else v = rnd32(r);
    if (evmc::is_zero(v)) v.bytes[0] = 1;
    return v;
}

struct Built {
    evmc::bytes32 root{silkworm::kEmptyRoot};
    MemNodes nodes;
};

//! The storage trie of `slots` and its rows, made by the serial early fold over an empty root.
Built build(const Slots& slots) {
    Built b;
    if (slots.empty()) return b;
    FoldSlots in;
    in.addr = kAddr;
    in.storage_root = silkworm::kEmptyRoot;
    for (const auto& [k, v] : slots) in.rows.push_back(FoldSlots::Row{k, {}, v, false, true});
    const MemNodes none;
    EarlyFoldWorker w{std::make_unique<MemBackend>(none)};
    CollectingNodeSink sink;
    EarlyResult r;
    REQUIRE(w.run(in, &sink, r));
    sink.join(*r.sink);
    for (const auto& p : sink.puts()) b.nodes.put(p);
    b.root = r.root;
    return b;
}

struct BlockShape {
    uint32_t modify{0}, erase{0}, insert{0}, zero_absent{0};
    bool erase_all{false};
};

//! A block's written rows over `slots` (pre-values as a capture has them), in no order.
std::vector<FoldSlots::Row> gen_rows(Rng& r, const Slots& slots, const BlockShape& sh) {
    std::map<evmc::bytes32, FoldSlots::Row, KeyLess> rows;
    std::vector<evmc::bytes32> keys;
    for (const auto& [k, v] : slots) keys.push_back(k);
    const auto pick = [&]() -> const evmc::bytes32* {
        if (keys.empty()) return nullptr;
        for (int t = 0; t < 20; ++t) {
            const auto& k = keys[r.below(static_cast<uint32_t>(keys.size()))];
            if (rows.count(k) == 0) return &k;
        }
        return nullptr;
    };
    if (sh.erase_all) {
        for (const auto& [k, v] : slots) rows[k] = FoldSlots::Row{k, v, {}, true, true};
    }
    for (uint32_t i = 0; i < sh.modify; ++i) {
        if (const auto* k = pick()) rows[*k] = FoldSlots::Row{*k, slots.at(*k), rnd_value(r), true, true};
    }
    for (uint32_t i = 0; i < sh.erase; ++i) {
        if (const auto* k = pick()) rows[*k] = FoldSlots::Row{*k, slots.at(*k), {}, true, true};
    }
    for (uint32_t i = 0; i < sh.insert; ++i) {
        const auto k = rnd32(r);
        // Read as zero first (db_initial) or written blind.
        rows[k] = r.pct(50) ? FoldSlots::Row{k, {}, rnd_value(r), true, true} : FoldSlots::Row{k, {}, rnd_value(r), false, true};
    }
    for (uint32_t i = 0; i < sh.zero_absent; ++i) {
        const auto k = rnd32(r);
        rows[k] = FoldSlots::Row{k, {}, {}, true, true};  // SSTORE 0 to an empty slot
    }
    std::vector<FoldSlots::Row> out;
    for (auto& [k, row] : rows) out.push_back(row);
    for (size_t i = out.size(); i > 1; --i) std::swap(out[i - 1], out[r.below(static_cast<uint32_t>(i))]);
    return out;
}

struct Result {
    bool ok{false};
    evmc::bytes32 root{};
    std::vector<BlockWriteSet::NodePut> puts;
    std::vector<evmc::bytes32> unlinks;
    size_t put_calls{0};
    uint64_t checks{0}, walk_bad{0}, drift{0}, hits{0};
    std::set<std::string> read;
    size_t parts{0}, engine{0};
};

void take(Result& res, CollectingNodeSink& sink, EarlyResult& r) {
    if (r.sink) sink.join(*r.sink);
    res.root = r.root;
    res.puts = sink.puts();
    res.unlinks = sink.unlinks();
    res.put_calls = sink.put_calls();
    res.checks = r.path_checks;
    res.walk_bad = r.path_walk_bad;
    res.drift = r.path_consumed_drift;
    res.hits = r.path_hits;
}

Result serial(const Built& b, const FoldSlots& in) {
    Result res;
    auto be = std::make_unique<MemBackend>(b.nodes);
    const MemBackend* bp = be.get();
    EarlyFoldWorker w{std::move(be)};
    CollectingNodeSink sink;
    EarlyResult r;
    res.ok = w.run(in, &sink, r);
    if (res.ok) take(res, sink, r);
    res.read = bp->read();
    return res;
}

//! Split, parts on `threads` threads (each its own backend), every `engine_every`-th part on this thread over a backend it
//! does not own (the engine's), then combined.
Result parted(const Built& b, const FoldSlots& in, unsigned threads, unsigned engine_every, uint32_t fallback_every = 0) {
    Result res;
    std::vector<FoldSlots> ps;
    std::vector<uint8_t> nibs;
    if (!FoldSlots::split(in, ps, nibs)) return res;
    res.parts = ps.size();
    std::vector<PartResult> out(ps.size());
    std::vector<uint8_t> clean(ps.size(), 0);
    CollectingNodeSink sink;
    std::vector<std::unique_ptr<MemBackend>> bes;
    for (unsigned t = 0; t <= threads; ++t) bes.push_back(std::make_unique<MemBackend>(b.nodes, fallback_every));
    const auto mine = [&](size_t i) { return engine_every != 0 && i % engine_every == 0; };
    std::atomic<size_t> next{0};
    std::vector<std::thread> ts;
    for (unsigned t = 0; t < threads; ++t) {
        ts.emplace_back([&, t] {
            EarlyFoldWorker wk{*bes[t]};  // its own backend; the read set is gathered from it
            for (;;) {
                const size_t i = next.fetch_add(1);
                if (i >= ps.size()) break;
                if (mine(i)) continue;
                clean[i] = wk.run_part(ps[i], nibs[i], i + 1 == ps.size(), &sink, out[i]) ? 1 : 0;
            }
        });
    }
    {
        EarlyFoldWorker eng{*bes[threads]};
        for (size_t i = 0; i < ps.size(); ++i) {
            if (!mine(i)) continue;
            clean[i] = eng.run_part(ps[i], nibs[i], i + 1 == ps.size(), &sink, out[i]) ? 1 : 0;
            ++res.engine;
        }
    }
    for (auto& t : ts) t.join();
    for (const auto& be : bes) {
        const auto s = be->read();
        res.read.insert(s.begin(), s.end());
    }
    for (const auto c : clean) {
        if (c == 0) return res;
    }
    EarlyResult r;
    res.ok = combine_parts(in.addr, out, &sink, r);
    if (res.ok) take(res, sink, r);
    return res;
}

void expect_same(const Result& a, const Result& b) {
    CHECK(a.root == b.root);
    REQUIRE(a.puts.size() == b.puts.size());
    bool same = true;
    for (size_t i = 0; i < a.puts.size(); ++i) {
        const auto& x = a.puts[i];
        const auto& y = b.puts[i];
        same = same && x.owner == y.owner && x.hash == y.hash && x.rlp == y.rlp && x.path_len == y.path_len && x.path == y.path;
    }
    CHECK(same);
    CHECK(a.unlinks == b.unlinks);
    CHECK(a.put_calls == b.put_calls);
    CHECK(a.checks == b.checks);
    CHECK(a.walk_bad == b.walk_bad);
    CHECK(a.drift == b.drift);
    CHECK(a.hits == b.hits);
    CHECK(a.read == b.read);
}

FoldSlots slots_of(const Built& b, std::vector<FoldSlots::Row> rows) {
    FoldSlots in;
    in.addr = kAddr;
    in.storage_root = b.root;
    in.rows = std::move(rows);
    return in;
}

}  // namespace

TEST_CASE("fold-parts: random blocks with changes, inserts and deletes fold as the serial early fold", "[fold][fold-parts]") {
    size_t split_used = 0, declined = 0, runs = 0;
    const uint32_t sizes[]{3, 20, 100, 600, 3000};
    for (uint64_t seed = 1; seed <= 60; ++seed) {
        Rng r{seed * 7919};
        const uint32_t n = sizes[seed % 5];
        Slots pre;
        while (pre.size() < n) pre[rnd32(r)] = rnd_value(r);
        const Built b = build(pre);
        for (int blk = 0; blk < 4; ++blk) {
            BlockShape sh;
            sh.modify = r.below(std::min<uint32_t>(n, 120));
            sh.erase = r.pct(70) ? r.below(std::min<uint32_t>(n, 60)) : 0;
            sh.insert = r.below(150);
            sh.zero_absent = r.below(6);
            const auto in = slots_of(b, gen_rows(r, pre, sh));
            CAPTURE(seed, blk, n, in.rows.size(), sh.modify, sh.erase, sh.insert);
            const auto a = serial(b, in);
            REQUIRE(a.ok);
            const auto p = parted(b, in, 3, 4);
            ++runs;
            if (!p.ok) {
                ++declined;
                continue;
            }
            ++split_used;
            CHECK(p.parts >= 2);
            expect_same(a, p);
        }
    }
    INFO("runs " << runs << " split " << split_used << " declined " << declined);
    CHECK(split_used * 10 >= runs * 8);  // the split is the common case, deletes included
}

TEST_CASE("fold-parts: a 1-slot account does not split, a 64+ slot one does", "[fold][fold-parts]") {
    Rng r{11};
    Slots pre;
    while (pre.size() < 500) pre[rnd32(r)] = rnd_value(r);
    const Built b = build(pre);
    {
        const auto in = slots_of(b, gen_rows(r, pre, BlockShape{1, 0, 0, 0}));
        REQUIRE(in.rows.size() == 1);
        std::vector<FoldSlots> ps;
        std::vector<uint8_t> nibs;
        CHECK_FALSE(FoldSlots::split(in, ps, nibs));
    }
    {
        const auto in = slots_of(b, gen_rows(r, pre, BlockShape{40, 20, 20, 2}));
        REQUIRE(in.rows.size() >= silkworm::cmd::state_transition::kFoldPartsMinSlots);
        const auto a = serial(b, in);
        const auto p = parted(b, in, 2, 3);
        REQUIRE(a.ok);
        REQUIRE(p.ok);
        CHECK(p.engine >= 1);
        CHECK(p.parts >= 8);
        expect_same(a, p);
    }
}

TEST_CASE("fold-parts: an account emptied, or left with one child of the root, folds serially", "[fold][fold-parts]") {
    for (uint64_t seed = 1; seed <= 10; ++seed) {
        Rng r{seed * 31};
        Slots pre;
        while (pre.size() < 80) pre[rnd32(r)] = rnd_value(r);
        const Built b = build(pre);
        CAPTURE(seed);
        {
            BlockShape sh;
            sh.erase_all = true;
            const auto in = slots_of(b, gen_rows(r, pre, sh));
            const auto a = serial(b, in);
            REQUIRE(a.ok);
            CHECK(a.root == silkworm::kEmptyRoot);
            CHECK_FALSE(parted(b, in, 3, 2).ok);
        }
        {
            // Every slot but those under one nibble deleted: the root collapses.
            std::vector<FoldSlots::Row> rows;
            const uint8_t keep = static_cast<uint8_t>(seed % 16);
            for (const auto& [k, v] : pre) {
                if ((zilkworm::keccak_bytes32(k).bytes[0] >> 4) != keep) rows.push_back(FoldSlots::Row{k, v, {}, true, true});
            }
            const auto in = slots_of(b, rows);
            const auto a = serial(b, in);
            REQUIRE(a.ok);
            CHECK_FALSE(parted(b, in, 3, 2).ok);
        }
        {
            // A whole subtrie deleted, others written: the split stands.
            std::vector<FoldSlots::Row> rows;
            const uint8_t gone = static_cast<uint8_t>(seed % 16);
            for (const auto& [k, v] : pre) {
                const bool under = (zilkworm::keccak_bytes32(k).bytes[0] >> 4) == gone;
                rows.push_back(under ? FoldSlots::Row{k, v, {}, true, true} : FoldSlots::Row{k, v, rnd_value(r), true, true});
            }
            const auto in = slots_of(b, rows);
            const auto a = serial(b, in);
            const auto p = parted(b, in, 3, 2);
            REQUIRE(a.ok);
            REQUIRE(p.ok);
            expect_same(a, p);
        }
    }
}

TEST_CASE("fold-parts: a part read through the hash table is unclean, never a different root", "[fold][fold-parts]") {
    size_t unclean = 0;
    for (uint64_t seed = 1; seed <= 10; ++seed) {
        Rng r{seed * 101};
        Slots pre;
        while (pre.size() < 400) pre[rnd32(r)] = rnd_value(r);
        const Built b = build(pre);
        const auto in = slots_of(b, gen_rows(r, pre, BlockShape{60, 10, 30, 0}));
        const auto a = serial(b, in);
        REQUIRE(a.ok);
        const auto p = parted(b, in, 3, 0, /*fallback_every=*/5);
        if (!p.ok) {
            ++unclean;
            continue;
        }
        CHECK(p.root == a.root);
    }
    CHECK(unclean >= 5);
}
