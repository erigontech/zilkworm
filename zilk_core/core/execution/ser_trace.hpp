// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --ser-trace <file>: one JSON line per transaction of the serial pass (path, failed keys, wait and re-execution cost,
// cold reads of an awaited capture, and for a re-executed one the writer that invalidated its capture). Measuring tool:
// no decision of the node reads it. Every method is noexcept; an allocation failure stops the block's trace.
// Diagnostics only: file I/O on the serial thread -- never in test1 configs.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unordered_map>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/types/block.hpp>

namespace silkworm {

class SerTrace {
  public:
    struct Row {
        size_t i{0};
        const char* path{"c1"};  //!< c1 c2 c3: a capture held; re: executed after a failed capture; no: no capture; rs: the pass won a race
        int64_t turn_ns{0};      //!< the pass reached the tx (steady clock)
        uint64_t wait_ns{0}, reexec_ns{0};
        uint8_t race{0};      //!< --spec-race-serial: 0 none, 1 the pass's run won, 2 the worker's capture won
        uint64_t race_ns{0};  //!< the pass's race run, won or dropped
        bool predicted{false};
        uint8_t s2_before{0}, s2_after{0};  //!< ReuseTable::state2 at the pass's arrival, after await2
        bool has2{false}, has3{false};
        std::string why[3];
        uint64_t gas_used{0};
        const TxCapture* first{nullptr};
        const TxCapture* held{nullptr};    //!< the capture applied
        const TxCapture* failed{nullptr};  //!< latest-made capture that failed (the writer probe's)
        uint8_t failed_round{0};
        uint32_t nk{0}, nw{0};  //!< mismatching keys of `failed`; of those, with no writer in the block
        long wf{-1}, wl{-1};    //!< min / max over mismatching keys of the key's last writer
    };
    Row row;

    SerTrace(std::FILE* f, const Block& b) noexcept : f_{f}, block_{b} {
        if (dead().load(std::memory_order_relaxed)) {
            broken_ = true;
            return;
        }
        guard([&] {
            info_.resize(b.transactions.size());
            std::fprintf(f_, "{\"blk\":%llu,\"ntx\":%zu,\"cb\":\"%s\"}\n", static_cast<unsigned long long>(b.header.number),
                         b.transactions.size(), to_hex(ByteView{b.header.beneficiary.bytes, 20}).c_str());
        });
    }
    ~SerTrace() {
        if (dead().load(std::memory_order_relaxed)) return;
        if (std::fflush(f_) != 0 || std::ferror(f_) != 0) {
            dead().store(true, std::memory_order_relaxed);
            std::fprintf(stderr, "--ser-trace: write failed, trace off\n");
        }
    }
    SerTrace(const SerTrace&) = delete;
    SerTrace& operator=(const SerTrace&) = delete;

    bool on() const noexcept { return !broken_; }
    static int64_t now() noexcept { return std::chrono::steady_clock::now().time_since_epoch().count(); }

    void begin(size_t i) noexcept {
        row.i = i;
        row.path = "c1";
        row.turn_ns = now();
        if (t0_ == 0) t0_ = row.turn_ns;
        row.wait_ns = row.reexec_ns = row.gas_used = row.race_ns = 0;
        row.race = 0;
        row.predicted = row.has2 = row.has3 = false;
        row.s2_before = row.s2_after = 0;
        for (auto& w : row.why) w.clear();
        row.first = row.held = row.failed = nullptr;
        row.failed_round = 0;
        row.nk = row.nw = 0;
        row.wf = row.wl = -1;
    }
    void why(int k, const std::string& w) noexcept {
        guard([&] { row.why[k] = w; });
    }

    //! Tx j's applied diff changed this account / slot.
    void wrote_account(size_t j, const evmc::address& a) noexcept {
        guard([&] { last_[akey(a)] = static_cast<uint32_t>(j); });
    }
    void wrote_slot(size_t j, const evmc::address& a, const evmc::bytes32& k) noexcept {
        guard([&] { last_[skey(a, k)] = static_cast<uint32_t>(j); });
    }
    //! A key of row.failed whose serial value differs from what the capture saw.
    void mismatch_account(const evmc::address& a) noexcept {
        guard([&] { mismatch(akey(a)); });
    }
    void mismatch_slot(const evmc::address& a, const evmc::bytes32& k) noexcept {
        guard([&] { mismatch(skey(a, k)); });
    }

    //! The row's tx is applied: print it.
    void tx(ReuseTable& rt) noexcept {
        if (broken_) return;
        const Row& r = row;
        TxInfo& me = info_[r.i];
        me.reexec = r.path[0] != 'c';
        me.apply_ns = now();
        me.pub_ns = r.held != nullptr ? r.held->t1_ns : 0;
        guard([&] { print(r, rt); });
    }

  private:
    struct TxInfo {
        bool reexec{false};
        int64_t apply_ns{0}, pub_ns{0};
    };

    static std::atomic<bool>& dead() noexcept {
        static std::atomic<bool> d{false};
        return d;
    }
    template <class F>
    void guard(F&& f) noexcept {
        if (broken_) return;
        try {
            f();
        } catch (...) {
            broken_ = true;
        }
    }
    static std::string akey(const evmc::address& a) { return std::string(reinterpret_cast<const char*>(a.bytes), 20); }
    static std::string skey(const evmc::address& a, const evmc::bytes32& k) {
        return akey(a) + std::string(reinterpret_cast<const char*>(k.bytes), 32);
    }
    void mismatch(const std::string& key) {
        ++row.nk;
        const auto it = last_.find(key);
        if (it == last_.end()) {
            ++row.nw;
            return;
        }
        const long j = it->second;
        row.wf = row.wf < 0 ? j : std::min(row.wf, j);
        row.wl = std::max(row.wl, j);
    }
    //! R: re-executed, L: its capture published after the reader's capture began, E: published before, N: none found.
    char writer_class(long j) const noexcept {
        if (j < 0 || row.failed == nullptr) return 'N';
        const TxInfo& w = info_[static_cast<size_t>(j)];
        if (w.reexec) return 'R';
        return w.pub_ns > row.failed->t0_ns ? 'L' : 'E';
    }
    long long rel_us(int64_t t) const noexcept { return t == 0 ? 0 : static_cast<long long>((t - t0_) / 1000); }

    void print(const Row& r, ReuseTable& rt) {
        const auto& txn = block_.transactions[r.i];
        const bool plain = r.path[0] == 'c' && r.path[1] == '1' && r.wait_ns < 50000;
        std::fprintf(f_, "{\"i\":%zu,\"p\":\"%s\",\"w\":%llu,\"x\":%llu,\"gl\":%llu,\"gu\":%llu", r.i, r.path,
                     static_cast<unsigned long long>(r.wait_ns), static_cast<unsigned long long>(r.reexec_ns),
                     static_cast<unsigned long long>(txn.gas_limit), static_cast<unsigned long long>(r.gas_used));
        if (r.race != 0) std::fprintf(f_, ",\"rc\":%u,\"rx\":%llu", r.race, static_cast<unsigned long long>(r.race_ns));
        if (!plain) {
            std::fprintf(f_, ",\"pr\":%d,\"a\":%u,\"e\":%u,\"h2\":%d,\"h3\":%d", r.predicted ? 1 : 0, r.s2_before,
                         r.s2_after, r.has2 ? 1 : 0, r.has3 ? 1 : 0);
            const auto snd = txn.sender();
            std::fprintf(f_, ",\"sn\":\"%s\",\"to\":\"%s\",\"al\":%zu,\"ty\":%d",
                         snd ? to_hex(ByteView{snd->bytes, 20}).c_str() : "",
                         txn.to ? to_hex(ByteView{txn.to->bytes, 20}).c_str() : "", txn.access_list.size(),
                         static_cast<int>(txn.type));
            std::fprintf(f_, ",\"y\":[\"%s\",\"%s\",\"%s\"]", r.why[0].c_str(), r.why[1].c_str(), r.why[2].c_str());
        }
        if (r.failed != nullptr && r.path[0] != 'c') {
            // times in us from the block's first turn; wa = serial apply of wl
            const int64_t wa = r.wl >= 0 ? info_[static_cast<size_t>(r.wl)].apply_ns : 0;
            std::fprintf(f_,
                         ",\"cr\":%u,\"nk\":%u,\"nw\":%u,\"wf\":%ld,\"wl\":%ld,\"cf\":\"%c\",\"cl\":\"%c\",\"tt\":%lld,"
                         "\"ct0\":%lld,\"ct1\":%lld,\"wa\":%lld",
                         r.failed_round, r.nk, r.nw, r.wf, r.wl, writer_class(r.wf), writer_class(r.wl), rel_us(r.turn_ns),
                         rel_us(r.failed->t0_ns), rel_us(r.failed->t1_ns), rel_us(wa));
        }
        if (r.first != nullptr && r.wait_ns >= 50000) {
            const auto& m = r.first->meas;  // the worker's run (--log-detail): wall, cpu and database wait, us
            std::fprintf(f_, ",\"mw\":%llu,\"mc\":%llu,\"md\":%u,\"mn\":%u", static_cast<unsigned long long>(m.wall_ns / 1000),
                         static_cast<unsigned long long>(m.cpu_ns / 1000), m.db_us, m.db_n);
            if (!r.first->cold.empty()) cold_list(r, rt);
        }
        std::fputs("}\n", f_);
    }

    void build_al() {
        al_built_ = true;
        for (size_t t = 0; t < block_.transactions.size(); ++t) {
            for (const auto& e : block_.transactions[t].access_list) {
                al_[akey(e.account)].push_back(static_cast<uint32_t>(t));
                for (const auto& k : e.storage_keys) al_[skey(e.account, k)].push_back(static_cast<uint32_t>(t));
            }
        }
    }
    //! Where the key was named before the run: bit0 the transaction's own access list, bit1 another's.
    unsigned al_flags(const std::string& key, size_t i) const {
        const auto it = al_.find(key);
        if (it == al_.end()) return 0;
        unsigned f = 0;
        for (const uint32_t t : it->second) f |= t == i ? 1u : 2u;
        return f;
    }
    //! The first published capture before i that read the key, or -1.
    static long earlier_reader(ReuseTable& rt, size_t i, const ColdRead& c) {
        for (size_t j = 0; j < i; ++j) {
            const TxCapture* cap = rt.ready(j);
            if (cap == nullptr) continue;
            if (c.kind == 0) {
                for (const auto& a : cap->accounts)
                    if (a.addr == c.addr) return static_cast<long>(j);
            } else if (c.kind == 1) {
                for (const auto& s : cap->slots)
                    if (s.addr == c.addr && s.key == c.key) return static_cast<long>(j);
            }
        }
        return -1;
    }
    void cold_list(const Row& r, ReuseTable& rt) {
        if (!al_built_) build_al();
        std::fputs(",\"cold\":[", f_);
        bool first = true;
        for (const auto& c : r.first->cold) {
            const unsigned fl = c.kind == 0   ? al_flags(akey(c.addr), r.i)
                                : c.kind == 1 ? al_flags(skey(c.addr, c.key), r.i)
                                              : 0u;
            const long ej = c.kind == 2 ? -1 : earlier_reader(rt, r.i, c);
            std::fprintf(f_, "%s[%d,\"%s\",\"%s\",%u,%u,%ld]", first ? "" : ",", c.kind,
                         to_hex(ByteView{c.addr.bytes, 20}).c_str(),
                         c.kind == 0 ? "" : to_hex(ByteView{c.key.bytes, 32}).c_str(), c.ns, fl, ej);
            first = false;
        }
        std::fputs("]", f_);
    }

    std::FILE* f_;
    const Block& block_;
    bool broken_{false};
    int64_t t0_{0};  //!< first turn of the block: origin of the printed times
    std::vector<TxInfo> info_;
    std::unordered_map<std::string, uint32_t> last_;  //!< key -> last tx whose applied diff changed it
    bool al_built_{false};
    std::unordered_map<std::string, std::vector<uint32_t>> al_;
};

}  // namespace silkworm

#endif  // HOST_EXEC
