// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --ser-trace <file>: one JSON line per transaction of the serial pass (what path it took, why a capture failed, what the
// wait and the re-execution cost, and for a transaction the pass waited for: its cold reads and whether each was knowable
// beforehand). A measuring tool: no decision of the node reads it.

#pragma once

#ifdef HOST_EXEC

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
    SerTrace(std::FILE* f, const Block& b) : f_{f}, block_{b} {
        std::fprintf(f_, "{\"blk\":%llu,\"ntx\":%zu,\"cb\":\"%s\"}\n",
                     static_cast<unsigned long long>(b.header.number), b.transactions.size(),
                     to_hex(ByteView{b.header.beneficiary.bytes, 20}).c_str());
    }

    struct Row {
        size_t i{0};
        const char* path{"c1"};  //!< c1 c2 c3: a capture held; re: executed after a failed capture; no: no capture
        uint64_t wait_ns{0}, reexec_ns{0};
        bool predicted{false};
        uint8_t s2_before{0}, s2_after{0};  //!< ReuseTable::state2 at the pass's arrival, after await2
        bool has2{false}, has3{false};
        std::string why[3];
        uint64_t gas_used{0};
        const TxCapture* first{nullptr};
    };

    void tx(const Row& r, ReuseTable& rt) {
        const auto& txn = block_.transactions[r.i];
        const bool plain = r.path[0] == 'c' && r.path[1] == '1' && r.wait_ns < 50000;
        std::fprintf(f_, "{\"i\":%zu,\"p\":\"%s\",\"w\":%llu,\"x\":%llu,\"gl\":%llu,\"gu\":%llu", r.i, r.path,
                     static_cast<unsigned long long>(r.wait_ns), static_cast<unsigned long long>(r.reexec_ns),
                     static_cast<unsigned long long>(txn.gas_limit), static_cast<unsigned long long>(r.gas_used));
        if (!plain) {
            std::fprintf(f_, ",\"pr\":%d,\"a\":%u,\"e\":%u,\"h2\":%d,\"h3\":%d", r.predicted ? 1 : 0, r.s2_before,
                         r.s2_after, r.has2 ? 1 : 0, r.has3 ? 1 : 0);
            const auto snd = txn.sender();
            std::fprintf(f_, ",\"sn\":\"%s\",\"to\":\"%s\",\"al\":%zu,\"ty\":%d",
                         snd ? to_hex(ByteView{snd->bytes, 20}).c_str() : "",
                         txn.to ? to_hex(ByteView{txn.to->bytes, 20}).c_str() : "",
                         txn.access_list.size(), static_cast<int>(txn.type));
            std::fprintf(f_, ",\"y\":[\"%s\",\"%s\",\"%s\"]", r.why[0].c_str(), r.why[1].c_str(), r.why[2].c_str());
        }
        if (r.first != nullptr && r.wait_ns >= 50000) {
            const auto& m = r.first->meas;  // the worker's run (--log-detail): wall, cpu and database wait, us
            std::fprintf(f_, ",\"mw\":%llu,\"mc\":%llu,\"md\":%u,\"mn\":%u", static_cast<unsigned long long>(m.wall_ns / 1000),
                         static_cast<unsigned long long>(m.cpu_ns / 1000), m.db_us, m.db_n);
            if (!r.first->cold.empty()) cold_list(r, rt);
        }
        std::fputs("}\n", f_);
    }

  private:
    using Index = std::unordered_map<std::string, std::vector<uint32_t>>;

    static std::string akey(const evmc::address& a) { return std::string(reinterpret_cast<const char*>(a.bytes), 20); }
    static std::string skey(const evmc::address& a, const evmc::bytes32& k) {
        return akey(a) + std::string(reinterpret_cast<const char*>(k.bytes), 32);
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
                         to_hex(ByteView{c.addr.bytes, 20}).c_str(), c.kind == 0 ? "" : to_hex(ByteView{c.key.bytes, 32}).c_str(),
                         c.ns, fl, ej);
            first = false;
        }
        std::fputs("]", f_);
    }

    std::FILE* f_;
    const Block& block_;
    bool al_built_{false};
    Index al_;
};

}  // namespace silkworm

#endif  // HOST_EXEC
